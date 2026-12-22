/*
 * DuetOS — AML method interpreter (v0): implementation.
 *
 * See aml_eval.h for the supported subset, the object model, and the
 * bounded GAPs. This is a recursive tree-walker over a method body's
 * TermList: EvalTermArg() yields a value, ExecTermList() runs
 * statements. No IR, no JIT — state is a small per-evaluation struct
 * with an AmlValue arena (so nested Packages don't touch the heap).
 *
 * Structure (top → bottom):
 *   - PkgLength / NameString decode (compact, file-local).
 *   - Region + Field runtime access.
 *   - EvalState + the arena.
 *   - EvalTermArg (operands + expression opcodes).
 *   - ExecTermList (statement opcodes + control flow).
 *   - Public API + self-test.
 */

#include "acpi/aml_eval.h"

#include "acpi/acpi.h"
#include "acpi/acpi_fadt_resolve.h"
#include "acpi/acpi_notify.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/kstack.h"
#include "mm/page.h"
#include "mm/stack_guard.h"
#include "time/timekeeper.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/smp.h"
#include "cpu/critical.h"
#include "mm/paging.h"
#include "security/me_psp_guard.h"
#endif

namespace duetos::acpi
{

namespace
{

// --- PkgLength (ACPI 6.x §20.2.4) -----------------------------------
bool ReadPkgLength(const u8* p, u32 remaining, u32* out_len, u32* out_consumed)
{
    if (remaining < 1)
        return false;
    const u8 lead = p[0];
    const u32 follow = (lead >> 6) & 0x3;
    if (remaining < 1 + follow)
        return false;
    if (follow == 0)
    {
        const u32 len = lead & 0x3F;
        if (len < 1)
            return false;
        *out_len = len;
        *out_consumed = 1;
        return true;
    }
    const u32 consumed = 1 + follow;
    u32 len = lead & 0x0F;
    for (u32 i = 0; i < follow; ++i)
        len |= u32(p[1 + i]) << (4 + i * 8);
    // ACPI §20.2.4: PkgLength includes its own lead + follow bytes;
    // accepting len < consumed lets `pos = start + len` rewind backwards.
    if (len < consumed)
        return false;
    *out_len = len;
    *out_consumed = consumed;
    return true;
}

inline bool IsLeadNameChar(u8 c)
{
    return c == '_' || (c >= 'A' && c <= 'Z');
}
inline bool IsNameChar(u8 c)
{
    return IsLeadNameChar(c) || (c >= '0' && c <= '9');
}

// Parse a NameString into its prefix shape + segments. We only need
// enough to (a) know how many bytes it consumed and (b) rebuild a
// candidate absolute path for namespace lookup.
struct NameRef
{
    char segs[15][5]; // up to 15 NameSegs, NUL-terminated
    u8 seg_count = 0;
    u8 caret = 0;      // leading '^' count
    bool root = false; // leading '\'
};

bool ReadNameRef(const u8* p, u32 remaining, NameRef* out, u32* consumed)
{
    *out = NameRef{};
    u32 pos = 0;
    if (pos < remaining && p[pos] == '\\')
    {
        out->root = true;
        ++pos;
    }
    else
    {
        while (pos < remaining && p[pos] == '^' && out->caret < 255)
        {
            ++out->caret;
            ++pos;
        }
    }
    if (pos >= remaining)
        return false;
    if (p[pos] == 0x00)
    {
        *consumed = pos + 1;
        return true; // NullName
    }
    u8 seg_count = 1;
    if (p[pos] == 0x2E)
    {
        seg_count = 2;
        ++pos;
    }
    else if (p[pos] == 0x2F)
    {
        ++pos;
        if (pos >= remaining)
            return false;
        seg_count = p[pos++];
        if (seg_count == 0 || seg_count > 15)
            return false;
    }
    if (pos + u32(seg_count) * 4 > remaining)
        return false;
    for (u8 s = 0; s < seg_count; ++s)
    {
        for (u8 i = 0; i < 4; ++i)
        {
            const u8 c = p[pos + i];
            if (i == 0 ? !IsLeadNameChar(c) : !IsNameChar(c))
                return false;
            out->segs[s][i] = char(c);
        }
        out->segs[s][4] = '\0';
        pos += 4;
    }
    out->seg_count = seg_count;
    *consumed = pos;
    return true;
}

void StrCopy(char* dst, const char* src, u32 cap)
{
    u32 i = 0;
    while (src[i] != '\0' && i + 1 < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

u32 StrLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

// Build the absolute path a NameRef denotes given the evaluating
// method's scope. ACPI's full multi-scope upward search is reduced
// to: absolute → as-is; caret → trim N segments off scope; relative
// → scope-prefixed, then (caller) progressively trims toward root.
bool ResolveAbsolute(const char* scope, const NameRef& nr, u32 trim_extra, char* out, u32 cap)
{
    char buf[64];
    u32 w = 0;
    if (nr.root)
    {
        buf[w++] = '\\';
    }
    else
    {
        u32 i = 0;
        while (scope[i] != '\0' && w + 1 < sizeof(buf))
            buf[w++] = scope[i++];
        u32 trims = nr.caret + trim_extra;
        for (u32 c = 0; c < trims; ++c)
        {
            while (w > 0 && buf[w - 1] != '.' && buf[w - 1] != '\\')
                --w;
            if (w > 0 && buf[w - 1] == '.')
                --w;
            else if (w == 0 || buf[w - 1] == '\\')
                return false;
        }
    }
    for (u8 s = 0; s < nr.seg_count; ++s)
    {
        const bool need_dot = (w > 0 && buf[w - 1] != '\\');
        if (need_dot)
        {
            if (w + 1 >= sizeof(buf))
                return false;
            buf[w++] = '.';
        }
        for (u8 i = 0; i < 4 && nr.segs[s][i] != '\0'; ++i)
        {
            if (w + 1 >= sizeof(buf))
                return false;
            buf[w++] = nr.segs[s][i];
        }
    }
    if (w + 1 > sizeof(buf) || w + 1 > cap)
        return false;
    buf[w] = '\0';
    StrCopy(out, buf, cap);
    return true;
}

// --- Region + Field runtime access ----------------------------------

struct RegionHandlerSlot
{
    AmlRegionHandler fn = nullptr;
    void* ctx = nullptr;
};
constinit RegionHandlerSlot g_region_handlers[6] = {}; // indexed by AmlRegionSpace 0..5

constexpr u32 kAmlMmioCacheSlots = 16u;
constinit AmlMmioPageCache<kAmlMmioCacheSlots> g_aml_mmio_cache{};

#if !defined(DUETOS_HOST_TEST)
constinit volatile u32 g_aml_mmio_lock = 0u;

// Preemption-off, IRQ-preserving atomic lock guarding `g_aml_mmio_cache`
// across lookup, MapMmio/remap, KernelTlbReclaimBarrier, and the volatile
// MMIO read/write. Keeping IF=1 allows peer TLB-shootdown IPIs to execute
// cleanly during cache-slot eviction while CriticalGuard prevents same-CPU
// preemption deadlocks.
class AmlMmioLockGuard
{
  public:
    AmlMmioLockGuard() : m_critical()
    {
        while (__atomic_exchange_n(&g_aml_mmio_lock, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
            asm volatile("pause" ::: "memory");
        }
    }
    ~AmlMmioLockGuard() { __atomic_store_n(&g_aml_mmio_lock, 0u, __ATOMIC_RELEASE); }

    AmlMmioLockGuard(const AmlMmioLockGuard&) = delete;
    AmlMmioLockGuard& operator=(const AmlMmioLockGuard&) = delete;

  private:
    cpu::CriticalGuard m_critical;
};

struct KernelMmioBackend
{
    void* MapFreshPage(u64 phys_page)
    {
        // MapMmio enforces MePspGuardIsForbiddenMmio and allocates a 4 KiB
        // slot out of the MMIO arena (capped at kAmlMmioCacheSlots * 4 KiB
        // = 64 KiB lifetime because evictions recycle existing VA slots).
        return mm::MapMmio(phys_page, mm::kPageSize);
    }

    void* RemapPage(void* existing_virt_page, u64 /*old_phys_page*/, u64 new_phys_page)
    {
        if (::duetos::security::MePspGuardIsForbiddenMmio(new_phys_page, mm::kPageSize))
        {
            KLOG_WARN_V("acpi/aml-eval", "SystemMemory MMIO remap refused — fenced coprocessor range", new_phys_page);
            return nullptr;
        }
        // KernelTlbReclaimBarrier requires IF=1 when SMP peers are online;
        // fail closed without unmapping the victim if a caller ever enters
        // eviction with interrupts masked under SMP.
        constexpr u64 kRflagsIf = 1ULL << 9;
        if (arch::SmpCpuIdLimit() > 1u && (arch::ReadRflags() & kRflagsIf) == 0ULL)
        {
            KLOG_WARN_V("acpi/aml-eval", "SystemMemory MMIO eviction refused with IF=0 under SMP", new_phys_page);
            return nullptr;
        }
        const uptr virt = reinterpret_cast<uptr>(existing_virt_page);
        mm::UnmapPage(virt);
        mm::KernelTlbReclaimBarrier(virt, mm::kPageSize);
        mm::MapPage(virt, new_phys_page, mm::kKernelMmio);
        return existing_virt_page;
    }
};
#else
constinit AmlHostMapPageFn g_host_map_fn = nullptr;
constinit AmlHostRemapPageFn g_host_remap_fn = nullptr;
constinit void* g_host_mmio_ctx = nullptr;
using AmlHostForbiddenMmioFn = bool (*)(void* ctx, u64 phys, u64 bytes);
constinit AmlHostForbiddenMmioFn g_host_forbidden_fn = nullptr;
constinit void* g_host_forbidden_ctx = nullptr;
constinit AmlHostRegionExprFn g_host_region_expr_fn = nullptr;
constinit void* g_host_region_expr_ctx = nullptr;

struct HostMmioBackend
{
    void* MapFreshPage(u64 phys_page)
    {
        if (g_host_map_fn == nullptr)
        {
            return nullptr;
        }
        return g_host_map_fn(g_host_mmio_ctx, phys_page);
    }

    void* RemapPage(void* existing_virt_page, u64 old_phys_page, u64 new_phys_page)
    {
        if (g_host_remap_fn != nullptr)
        {
            return g_host_remap_fn(g_host_mmio_ctx, existing_virt_page, old_phys_page, new_phys_page);
        }
        if (g_host_map_fn != nullptr)
        {
            return g_host_map_fn(g_host_mmio_ctx, new_phys_page);
        }
        return nullptr;
    }
};
#endif

bool IsSystemMemoryPageForbidden(u64 phys_page)
{
#if !defined(DUETOS_HOST_TEST)
    return ::duetos::security::MePspGuardIsForbiddenMmio(phys_page, mm::kPageSize);
#else
    return (g_host_forbidden_fn != nullptr) && g_host_forbidden_fn(g_host_forbidden_ctx, phys_page, mm::kPageSize);
#endif
}

bool SystemMemoryAccess(bool write, u64 addr, u32 width_bits, u64* value)
{
    if (value == nullptr)
    {
        return false;
    }
    const AmlSystemMemoryPlan plan = AmlPlanSystemMemoryAccess(addr, width_bits, mm::kDirectMapBytes);
    if (!plan.valid)
    {
        return false;
    }
    // Enforce the ME/PSP coprocessor MMIO fence unconditionally up front for
    // every page touched by the access (covering <1 GiB direct-map paths,
    // 2-page straddles, and any pre-fence cached MMIO slots).
    if (IsSystemMemoryPageForbidden(plan.page_base) ||
        (plan.page_count == 2u && IsSystemMemoryPageForbidden(plan.second_page_base)))
    {
        KLOG_WARN_V("acpi/aml-eval", "SystemMemory access refused — fenced coprocessor range", plan.phys_addr);
        return false;
    }
    if (plan.use_direct_map)
    {
        void* page0 = mm::PhysToVirt(plan.page_base);
        if (page0 == nullptr)
        {
            return false;
        }
        void* page1 = (plan.page_count == 2u) ? mm::PhysToVirt(plan.second_page_base) : nullptr;
        if (plan.page_count == 2u && page1 == nullptr)
        {
            return false;
        }
        return AmlExecuteMappedSystemMemory(plan, page0, page1, write, value);
    }

#if !defined(DUETOS_HOST_TEST)
    // KernelTlbReclaimBarrier (invoked on cache eviction) requires IF=1 when
    // SMP peers are online. Checking before acquiring AmlMmioLockGuard also
    // prevents an AB-BA deadlock if a peer holds the lock in a synchronous
    // TLB shootdown while this CPU spins with IF=0.
    constexpr u64 kRflagsIf = 1ULL << 9;
    if (arch::SmpCpuIdLimit() > 1u && (arch::ReadRflags() & kRflagsIf) == 0ULL)
    {
        KLOG_WARN_V("acpi/aml-eval", "SystemMemory MMIO access refused with IF=0 under SMP", plan.phys_addr);
        return false;
    }
    AmlMmioLockGuard lock_guard;
    KernelMmioBackend backend;
#else
    HostMmioBackend backend;
#endif
    void* page0 = g_aml_mmio_cache.AcquirePage(backend, plan.page_base);
    if (page0 == nullptr)
    {
        return false;
    }
    void* page1 = nullptr;
    if (plan.page_count == 2u)
    {
        // Pin page0's physical frame so acquiring page1 cannot evict page0.
        page1 = g_aml_mmio_cache.AcquirePage(backend, plan.second_page_base, plan.page_base);
        if (page1 == nullptr)
        {
            return false;
        }
    }
    return AmlExecuteMappedSystemMemory(plan, page0, page1, write, value);
}

bool DirectRegionAccess(AmlRegionSpace space, bool write, u64 addr, u32 width_bits, u64* value)
{
    switch (space)
    {
    case AmlRegionSpace::SystemIO:
    {
        // Refuse rather than narrow: a port past 0xFFFF would wrap round to
        // an unrelated device, and x86 has no 64-bit port access.
        if (width_bits > 32 || !AcpiIoPortSpanValid(addr, width_bits / 8u))
        {
            KLOG_ONCE_WARN_V("acpi/aml-eval", "SystemIO access outside port space refused", addr);
            return false;
        }
#if !defined(DUETOS_HOST_TEST)
        const u16 port = static_cast<u16>(addr);
        if (write)
        {
            if (width_bits <= 8)
                arch::Outb(port, static_cast<u8>(*value));
            else if (width_bits <= 16)
                arch::Outw(port, static_cast<u16>(*value));
            else
                arch::Outl(port, static_cast<u32>(*value));
            return true;
        }
        if (width_bits <= 8)
            *value = arch::Inb(port);
        else if (width_bits <= 16)
            *value = arch::Inw(port);
        else
            *value = arch::Inl(port);
        return true;
#else
        (void)write;
        (void)addr;
        (void)width_bits;
        (void)value;
        return false;
#endif
    }
    case AmlRegionSpace::SystemMemory:
        return SystemMemoryAccess(write, addr, width_bits, value);
    default:
        return false;
    }
}

bool RegionAccess(AmlRegionSpace space, bool write, u64 addr, u32 width_bits, u64* value)
{
    if (space == AmlRegionSpace::SystemIO || space == AmlRegionSpace::SystemMemory)
        return DirectRegionAccess(space, write, addr, width_bits, value);
    const u8 idx = u8(space);
    if (idx < 6 && g_region_handlers[idx].fn != nullptr)
        return g_region_handlers[idx].fn(g_region_handlers[idx].ctx, write, addr, width_bits, value);
    return false; // no backend → Ones on read, dropped write
}

// Derive the parent scope of a canonical AML path (e.g. "\_SB.PCI0.REG0"
// -> "\_SB.PCI0", "\REG0" -> "\").
void DeriveParentScope(const char* path, char* out, u32 cap)
{
    if (path == nullptr || out == nullptr || cap < 2)
        return;
    u32 len = StrLen(path);
    u32 last_dot = len;
    for (u32 i = 0; i < len; ++i)
    {
        if (path[i] == '.')
            last_dot = i;
    }
    if (last_dot < len && last_dot > 0)
    {
        u32 n = last_dot < (cap - 1) ? last_dot : (cap - 1);
        for (u32 i = 0; i < n; ++i)
            out[i] = path[i];
        out[n] = '\0';
        return;
    }
    out[0] = '\\';
    out[1] = '\0';
}

bool FetchRegionExprBytes(const AmlRegionInfo* ri, const u8** expr_bytes, u32* expr_len)
{
#if !defined(DUETOS_HOST_TEST)
    return AmlRegionExprBytes(ri, expr_bytes, expr_len);
#else
    if (g_host_region_expr_fn != nullptr)
        return g_host_region_expr_fn(g_host_region_expr_ctx, ri, expr_bytes, expr_len);
    return false;
#endif
}

struct Arena;

bool EvalComputedRegionBoundsInArena(const u8* expr_bytes, u32 expr_len, const char* scope, Arena* caller_arena,
                                     u8 depth, u64* out_base, u64* out_length);

bool ResolveRegionBounds(const AmlRegionInfo* ri, Arena* caller_arena, u8 region_depth, u64* out_base, u64* out_length)
{
    if (ri == nullptr || out_base == nullptr || out_length == nullptr)
        return false;
    // A zero-length region contains no address, so it allows no access. It must
    // not mean "length unknown, skip the bounds check".
    if (ri->computed == 0)
    {
        if (ri->length == 0)
        {
            KLOG_ONCE_WARN_V("acpi/aml-eval", "access to a zero-length OperationRegion refused", ri->base);
            return false;
        }
        if (ri->base > (~0ULL - ri->length))
            return false;
        *out_base = ri->base;
        *out_length = ri->length;
        return true;
    }
    const u8* expr_bytes = nullptr;
    u32 expr_len = 0;
    if (!FetchRegionExprBytes(ri, &expr_bytes, &expr_len))
        return false;
    char scope[64];
    DeriveParentScope(ri->path, scope, sizeof(scope));
    if (!EvalComputedRegionBoundsInArena(expr_bytes, expr_len, scope, caller_arena, region_depth, out_base, out_length))
        return false;
    if (*out_length == 0)
    {
        KLOG_ONCE_WARN_V("acpi/aml-eval", "access to a zero-length computed OperationRegion refused", *out_base);
        return false;
    }
    return true;
}

// Read/write a FieldUnit. Splits the access into access_bytes-sized
// units (the AccessType the Field declared) and assembles up to 64
// bits. Read-modify-write on the partial head/tail unit for writes.
bool FieldRead(const AmlFieldInfo* fi, u64* out, Arena* caller_arena, u8 region_depth)
{
    const AmlRegionInfo* ri = AmlRegionFind(fi->region);
    if (ri == nullptr || fi->bit_width == 0 || fi->bit_width > 64)
        return false;
    u64 reg_base = 0;
    u64 reg_len = 0;
    if (!ResolveRegionBounds(ri, caller_arena, region_depth, &reg_base, &reg_len))
        return false;
    const u32 acc = fi->access_bytes ? fi->access_bytes : 1;
    const u32 acc_bits = acc * 8;
    u64 result = 0;
    u32 got = 0;
    u32 bit = fi->bit_offset;
    while (got < fi->bit_width)
    {
        const u64 unit_index = bit / acc_bits;
        const u32 unit_lo = bit % acc_bits;
        const u64 byte_off = unit_index * static_cast<u64>(acc);
        if (byte_off > reg_len || static_cast<u64>(acc) > (reg_len - byte_off))
            return false;
        if (reg_base > (~0ULL - byte_off))
            return false;
        const u64 unit_addr = reg_base + byte_off;
        u64 raw = 0;
        if (!RegionAccess(ri->space, false, unit_addr, acc_bits, &raw))
            return false;
        u32 take = acc_bits - unit_lo;
        if (take > fi->bit_width - got)
            take = fi->bit_width - got;
        const u64 mask = (take >= 64) ? ~0ULL : ((1ULL << take) - 1);
        result |= ((raw >> unit_lo) & mask) << got;
        got += take;
        bit += take;
    }
    *out = result;
    return true;
}

bool FieldWrite(const AmlFieldInfo* fi, u64 in, Arena* caller_arena, u8 region_depth)
{
    const AmlRegionInfo* ri = AmlRegionFind(fi->region);
    if (ri == nullptr || fi->bit_width == 0 || fi->bit_width > 64)
        return false;
    u64 reg_base = 0;
    u64 reg_len = 0;
    if (!ResolveRegionBounds(ri, caller_arena, region_depth, &reg_base, &reg_len))
        return false;
    const u32 acc = fi->access_bytes ? fi->access_bytes : 1;
    const u32 acc_bits = acc * 8;
    u32 done = 0;
    u32 bit = fi->bit_offset;
    while (done < fi->bit_width)
    {
        const u64 unit_index = bit / acc_bits;
        const u32 unit_lo = bit % acc_bits;
        const u64 byte_off = unit_index * static_cast<u64>(acc);
        if (byte_off > reg_len || static_cast<u64>(acc) > (reg_len - byte_off))
            return false;
        if (reg_base > (~0ULL - byte_off))
            return false;
        const u64 unit_addr = reg_base + byte_off;
        u32 put = acc_bits - unit_lo;
        if (put > fi->bit_width - done)
            put = fi->bit_width - done;
        const u64 fmask = (put >= 64) ? ~0ULL : ((1ULL << put) - 1);
        u64 raw = 0;
        if (put != acc_bits)
        {
            // Without the current value the neighbouring bits are unknown;
            // writing zeros there would clear them. Abandon the write.
            if (!RegionAccess(ri->space, false, unit_addr, acc_bits, &raw))
            {
                KLOG_ONCE_WARN_V("acpi/aml-eval", "partial field write abandoned: register read failed", unit_addr);
                return false;
            }
        }
        raw &= ~(fmask << unit_lo);
        raw |= ((in >> done) & fmask) << unit_lo;
        if (!RegionAccess(ri->space, true, unit_addr, acc_bits, &raw))
            return false;
        done += put;
        bit += put;
    }
    return true;
}

} // namespace

void AmlRegisterRegionHandler(AmlRegionSpace space, AmlRegionHandler handler, void* ctx)
{
    const u8 idx = u8(space);
    if (idx >= 6)
        return;
    g_region_handlers[idx] = RegionHandlerSlot{handler, ctx};
    KLOG_INFO_V("acpi/aml-eval", "region handler registered for space", idx);
}

namespace
{

// How deep an evaluation nests is up to the firmware, so the depth caps below
// are not enough: what runs out is stack bytes. Every recursion also checks
// StackHasRoom.
//
// Left free on a task's stack: for leaf calls, region handlers, logging and
// interrupts. The longest way from one check to the next takes 12.4 KiB of
// frames: a field access that evaluates the bounds of a computed
// OperationRegion.
constexpr u64 kEvalStackReserve = 24u * 1024u;
// From the outermost frame, on a stack of unknown size: the 1 MiB boot stack,
// which also holds the frames of the boot path. aml_eval_stack lowers it.
#if !defined(DUETOS_AML_UNKNOWN_STACK_BUDGET)
constexpr u64 kEvalStackBudget = 640u * 1024u;
#else
constexpr u64 kEvalStackBudget = DUETOS_AML_UNKNOWN_STACK_BUDGET;
#endif

bool StackHasRoom(u64 entry_stack)
{
    const u64 here = mm::CurrentStackFrameAddr();
    u64 low = 0u;
    if (mm::KernelStackUsableRangeOf(here, &low, nullptr))
        return here - low > kEvalStackReserve;
    return entry_stack <= here || entry_stack - here < kEvalStackBudget;
}

// Per-evaluation node arena for Package elements (so nested packages
// don't churn the kernel heap). Lives on the stack of the outermost
// AmlEvaluate frame and is threaded through every recursive call.
class LiveName;
struct Arena
{
    AmlValue nodes[kAmlArenaCap];
    const u64 entry_stack = mm::CurrentStackFrameAddr();
    u16 used = 0;
    // Bounds of the whole evaluation. They live here, not in EvalState: every
    // method call and every Name lookup starts a new EvalState, so a limit kept
    // there starts again at zero (a Name that names itself recursed for ever).
    u16 expr_depth = 0;    // TermArg operand recursion (ML-04)
    u16 term_depth = 0;    // ExecTermList statement-block nesting
    u32 steps = 0;         // statements and operands evaluated
    u64 delay_left_ns = 0; // Stall / Sleep time still allowed
    bool stopped = false;  // a bound was hit: every level gives up
    const LiveName* live_names = nullptr;
    Arena();
    int Alloc() { return used < kAmlArenaCap ? int(used++) : -1; }
    bool Step();
    bool HasStack();
    bool Within(u32 level, u32 limit);
};

constexpr u8 kMaxCallDepth = 12;
// ML-04: bound TermArg operand recursion (e.g. nested Add(Add(...))).
// The operand path (binop -> ReadIntArg -> EvalTermArg) consumes no arena
// and is otherwise limited only by table length, so a crafted DSDT/SSDT
// can recurse until it overruns the 128 KiB kernel stack (mm/kstack.h).
constexpr u16 kMaxExprDepth = 64;
// iasl nests every ElseIf and Case one block deeper. The limit leaves 32 to
// each body of the longest call chain (the first method and kMaxCallDepth
// calls). HasStack() ends the recursion before that where it has to.
constexpr u16 kMaxTermDepth = 32u * (kMaxCallDepth + 1u);
constexpr u8 kMaxRegionEvalDepth = 4u;
// Passes of one While before it is taken for a runaway loop and left.
constexpr u32 kMaxLoopPasses = 100'000u;
// Room for one loop that uses all its passes at 20 steps each (a compare and
// two sums take 11). A loop inside a loop, or methods that call each other in
// a tree, would otherwise run for hours. The fuzz build lowers it.
#if !defined(DUETOS_AML_MAX_EVAL_STEPS)
constexpr u32 kMaxEvalSteps = 20u * kMaxLoopPasses;
#else
constexpr u32 kMaxEvalSteps = DUETOS_AML_MAX_EVAL_STEPS;
#endif
// Longest total Stall + Sleep: _PTS and _WAK of real machines stay far below.
constexpr u64 kMaxEvalDelayNs = 10'000'000'000ULL;

Arena::Arena() : delay_left_ns(kMaxEvalDelayNs) {}

// Account for one statement or operand. False once the evaluation is over any
// of its bounds; it then stays false, so that a caller which ignores a failed
// operand gets no further than its own opcode. What such an opcode can still do
// checks `stopped` itself: StoreToTarget, Notify and the entry points' result.
bool Arena::Step()
{
    if (stopped)
        return false;
    if (++steps > kMaxEvalSteps)
    {
        stopped = true;
        KLOG_ONCE_WARN_V("acpi/aml-eval", "evaluation stopped: too much work, steps", steps);
        return false;
    }
    return HasStack();
}

// False, and the evaluation is over, when too little of the stack is left.
bool Arena::HasStack()
{
    if (stopped)
        return false;
    if (StackHasRoom(entry_stack))
        return true;
    stopped = true;
    KLOG_ONCE_WARN_V("acpi/aml-eval", "evaluation stopped: stack nearly used up, steps", steps);
    return false;
}

// The same for a nesting level: false, and the evaluation is over, past `limit`.
bool Arena::Within(u32 level, u32 limit)
{
    if (level <= limit)
        return true;
    if (!stopped)
        KLOG_ONCE_WARN_V("acpi/aml-eval", "evaluation stopped: nested too deep, levels", level);
    stopped = true;
    return false;
}

// A Name of the namespace while its value is worked out, linked to the ones
// that led to it. A Name that is needed for its own value has none, and the
// evaluation is over. The depth limits do not see every such loop: a Package
// that holds itself fills the arena first, and would come out with holes.
class LiveName
{
  public:
    LiveName(Arena& arena, const AmlNamespaceEntry* name)
        : m_arena(arena), m_name(name), m_outer(arena.live_names)
    {
        for (const LiveName* n = m_outer; n != nullptr; n = n->m_outer)
        {
            if (n->m_name != name)
                continue;
            if (!arena.stopped)
                KLOG_ONCE_WARN_V("acpi/aml-eval", "evaluation stopped: a Name needs its own value, steps", arena.steps);
            arena.stopped = true;
            break;
        }
        arena.live_names = this;
    }
    ~LiveName() { m_arena.live_names = m_outer; }
    LiveName(const LiveName&) = delete;
    LiveName& operator=(const LiveName&) = delete;

  private:
    Arena& m_arena;
    const AmlNamespaceEntry* const m_name;
    const LiveName* const m_outer;
};

// Names and buffer fields a method declares while it runs. They belong to that
// one invocation: a called method does not see them, and they end with it.
constexpr u8 kMaxMethodNames = 12;
constexpr u8 kMaxMethodBufferFields = 12;

struct MethodName
{
    char seg[5];
    u16 node; // arena index of the value
};

struct MethodBufferField
{
    enum class Source : u8
    {
        Local,
        Arg,
        Node // arena value of a MethodName
    };
    char seg[5];
    Source source;
    u16 index;
    u32 bit_offset;
    u32 bit_width;
};

struct EvalState
{
    Arena& arena;
    const char* scope; // canonical path of the running method
    AmlValue args[7] = {};
    u8 argc = 0;
    AmlValue locals[8] = {};
    AmlValue retval{};
    bool returned = false;
    bool brk = false;
    bool cont = false;
    u8 depth = 0;              // method-call recursion depth
    u8 region_eval_depth = 0u; // per-evaluation computed OperationRegion depth guard
    u8 name_count = 0;
    u8 buffer_field_count = 0;
    MethodName names[kMaxMethodNames] = {};
    MethodBufferField buffer_fields[kMaxMethodBufferFields] = {};

    EvalState(Arena& a, const char* s, const AmlValue* in_args, u32 in_argc) : arena(a), scope(s)
    {
        const u32 count = (in_args != nullptr) ? (in_argc > 7 ? 7 : in_argc) : 0;
        argc = static_cast<u8>(count);
        for (u32 i = 0; i < count; ++i)
        {
            args[i] = in_args[i];
        }
    }
};

u64 AsInteger(const AmlValue& v)
{
    switch (v.type)
    {
    case AmlType::Integer:
        return v.integer;
    case AmlType::Buffer:
    {
        u64 r = 0;
        const u32 n = v.len > 8 ? 8 : v.len;
        for (u32 i = 0; i < n; ++i)
            r |= u64(v.bytes[i]) << (i * 8);
        return r;
    }
    default:
        return 0;
    }
}

// AML compares two buffers (a UUID, for example) or two strings byte by byte;
// anything else compares as integers.
bool AmlValuesEqual(const AmlValue& a, const AmlValue& b)
{
    if (a.type != b.type || (a.type != AmlType::Buffer && a.type != AmlType::String))
        return AsInteger(a) == AsInteger(b);
    if (a.len != b.len)
        return false;
    for (u32 i = 0; i < a.len; ++i)
    {
        if (a.bytes[i] != b.bytes[i])
            return false;
    }
    return true;
}

// The single plain segment a method-local name is found by; nullptr when the
// reference is rooted, has a '^', or spans several segments.
const char* MethodLocalSeg(const NameRef& nr)
{
    return (!nr.root && nr.caret == 0 && nr.seg_count == 1) ? nr.segs[0] : nullptr;
}

bool SegEq(const char* a, const char* b)
{
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

MethodName* FindMethodName(EvalState& st, const char* seg)
{
    for (u8 i = 0; i < st.name_count; ++i)
    {
        if (SegEq(st.names[i].seg, seg))
            return &st.names[i];
    }
    return nullptr;
}

const MethodBufferField* FindMethodBufferField(const EvalState& st, const char* seg)
{
    for (u8 i = 0; i < st.buffer_field_count; ++i)
    {
        if (SegEq(st.buffer_fields[i].seg, seg))
            return &st.buffer_fields[i];
    }
    return nullptr;
}

// Declare `seg` (or give an existing declaration a new value: a Name inside a
// While runs once per pass). False when the table or the arena is full.
bool DeclareMethodName(EvalState& st, const char* seg, const AmlValue& value)
{
    MethodName* slot = FindMethodName(st, seg);
    if (slot == nullptr)
    {
        if (st.name_count >= kMaxMethodNames)
            return false;
        const int node = st.arena.Alloc();
        if (node < 0)
            return false;
        slot = &st.names[st.name_count++];
        StrCopy(slot->seg, seg, sizeof(slot->seg));
        slot->node = static_cast<u16>(node);
    }
    st.arena.nodes[slot->node] = value;
    return true;
}

AmlValue* MethodBufferFieldSource(EvalState& st, const MethodBufferField& f)
{
    switch (f.source)
    {
    case MethodBufferField::Source::Local:
        return &st.locals[f.index];
    case MethodBufferField::Source::Arg:
        return &st.args[f.index];
    case MethodBufferField::Source::Node:
    default:
        return &st.arena.nodes[f.index];
    }
}

// The source may have been reassigned since the field was declared, so the
// range is checked on every access, not only at the declaration.
bool MethodBufferFieldInRange(const AmlValue& src, const MethodBufferField& f)
{
    const u32 bits = static_cast<u32>(src.len) * 8u;
    return src.type == AmlType::Buffer && f.bit_width != 0 && f.bit_width <= bits && f.bit_offset <= bits - f.bit_width;
}

bool ReadMethodBufferField(EvalState& st, const MethodBufferField& f, AmlValue& out)
{
    const AmlValue& src = *MethodBufferFieldSource(st, f);
    if (!MethodBufferFieldInRange(src, f))
        return false;
    AmlValue v;
    v.type = f.bit_width <= 64u ? AmlType::Integer : AmlType::Buffer;
    v.len = v.type == AmlType::Buffer ? static_cast<u16>((f.bit_width + 7u) / 8u) : u16{0};
    for (u32 i = 0; i < f.bit_width; ++i)
    {
        const u32 bit = f.bit_offset + i;
        const u64 one = (src.bytes[bit / 8u] >> (bit % 8u)) & 1u;
        if (v.type == AmlType::Integer)
            v.integer |= one << i;
        else
            v.bytes[i / 8u] = static_cast<u8>(v.bytes[i / 8u] | (one << (i % 8u)));
    }
    out = v;
    return true;
}

bool WriteMethodBufferField(EvalState& st, const MethodBufferField& f, const AmlValue& v)
{
    AmlValue& dst = *MethodBufferFieldSource(st, f);
    if (!MethodBufferFieldInRange(dst, f))
        return false;
    for (u32 i = 0; i < f.bit_width; ++i)
    {
        // A value shorter than the field is extended with zeros.
        u32 one = 0;
        if (v.type == AmlType::Buffer)
            one = (i / 8u) < v.len ? (static_cast<u32>(v.bytes[i / 8u]) >> (i % 8u)) & 1u : 0u;
        else
            one = i < 64u ? static_cast<u32>((AsInteger(v) >> i) & 1u) : 0u;
        const u32 bit = f.bit_offset + i;
        const u32 mask = 1u << (bit % 8u);
        dst.bytes[bit / 8u] = static_cast<u8>((dst.bytes[bit / 8u] & ~mask) | (one != 0u ? mask : 0u));
    }
    return true;
}

// Length of a resource template without its End Tag; false when there is none.
bool ResourceTemplateBodyLength(const AmlValue& t, u32* out_len)
{
    if (t.type != AmlType::Buffer)
        return false;
    u32 pos = 0;
    while (pos < t.len)
    {
        const u8 tag = t.bytes[pos];
        u32 step = 0;
        if ((tag & 0x80u) == 0u)
        {
            if (((tag >> 3) & 0x0Fu) == 0x0Fu)
            {
                *out_len = pos;
                return true;
            }
            step = 1u + (tag & 0x07u);
        }
        else
        {
            if (t.len - pos < 3u)
                return false;
            step = 3u + (static_cast<u32>(t.bytes[pos + 1u]) | (static_cast<u32>(t.bytes[pos + 2u]) << 8u));
        }
        if (step > t.len - pos)
            return false;
        pos += step;
    }
    return false;
}

// ConcatenateResTemplate: a's descriptors, then b's, then one End Tag.
bool JoinResourceTemplates(const AmlValue& a, const AmlValue& b, AmlValue& out)
{
    u32 la = 0;
    u32 lb = 0;
    if (!ResourceTemplateBodyLength(a, &la) || !ResourceTemplateBodyLength(b, &lb) || la + lb + 2u > kAmlBufCap)
        return false;
    AmlValue v;
    v.type = AmlType::Buffer;
    v.len = static_cast<u16>(la + lb + 2u);
    for (u32 i = 0; i < la; ++i)
        v.bytes[i] = a.bytes[i];
    for (u32 i = 0; i < lb; ++i)
        v.bytes[la + i] = b.bytes[i];
    v.bytes[la + lb] = 0x79; // End Tag; checksum 0 = "not computed"
    out = v;
    return true;
}

// Forward decls — the evaluator is mutually recursive.
bool EvalTermArg(const u8* p, u32 len, u32& pos, EvalState& st, AmlValue& out);
bool ExecTermList(const u8* p, u32 len, u32 begin, u32 end, EvalState& st);
bool InvokeMethod(const char* abs_path, const AmlNamespaceEntry* m, EvalState& st, const u8* caller, u32 caller_len,
                  u32& pos, AmlValue& out);

// Mutable overlay for Name objects. The parsed namespace is read-only AML,
// so `Store(value, NameObject)` is recorded here, keyed by the canonical
// absolute path, and consulted ahead of the static initializer on every Name
// read. Only Integer values are held (composite values live in a per-call
// arena that dies with the evaluation). Bounded: when the table is full the
// store is dropped with a one-shot-per-event warning and the Name keeps its
// previous value.
constexpr u32 kNameOverlayCap = 32u;
struct NameOverlaySlot
{
    char path[64];
    u64 value;
    bool used;
};
constinit NameOverlaySlot g_name_overlay[kNameOverlayCap] = {};
constinit volatile u32 g_name_overlay_lock = 0u;
constinit u32 g_name_overlay_dropped = 0u;

class NameOverlayGuard
{
  public:
    NameOverlayGuard()
#if !defined(DUETOS_HOST_TEST)
        : m_critical()
#endif
    {
        while (__atomic_exchange_n(&g_name_overlay_lock, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if !defined(DUETOS_HOST_TEST)
            asm volatile("pause" ::: "memory");
#endif
        }
    }
    ~NameOverlayGuard() { __atomic_store_n(&g_name_overlay_lock, 0u, __ATOMIC_RELEASE); }
    NameOverlayGuard(const NameOverlayGuard&) = delete;
    NameOverlayGuard& operator=(const NameOverlayGuard&) = delete;

  private:
#if !defined(DUETOS_HOST_TEST)
    cpu::CriticalGuard m_critical;
#endif
};

bool NameOverlayPathEq(const char* a, const char* b)
{
    u32 i = 0;
    for (; i < 64u; ++i)
    {
        if (a[i] != b[i])
            return false;
        if (a[i] == '\0')
            return true;
    }
    return true;
}

bool NameOverlayGet(const char* path, u64& out)
{
    NameOverlayGuard g;
    for (u32 i = 0; i < kNameOverlayCap; ++i)
    {
        if (g_name_overlay[i].used && NameOverlayPathEq(g_name_overlay[i].path, path))
        {
            out = g_name_overlay[i].value;
            return true;
        }
    }
    return false;
}

// Returns false when the table is full (store dropped).
bool NameOverlaySet(const char* path, u64 value)
{
    NameOverlayGuard g;
    NameOverlaySlot* free_slot = nullptr;
    for (u32 i = 0; i < kNameOverlayCap; ++i)
    {
        NameOverlaySlot& sl = g_name_overlay[i];
        if (sl.used && NameOverlayPathEq(sl.path, path))
        {
            sl.value = value;
            return true;
        }
        if (!sl.used && free_slot == nullptr)
            free_slot = &sl;
    }
    if (free_slot == nullptr)
    {
        ++g_name_overlay_dropped;
        return false;
    }
    StrCopy(free_slot->path, path, sizeof(free_slot->path));
    free_slot->value = value;
    free_slot->used = true;
    return true;
}

// A store destination. NullName / unsupported -> Discard (store is a
// no-op, evaluation continues). A Name object is written to the overlay
// above (Integer values only; other value types are dropped).
struct Target
{
    enum class Kind : u8
    {
        Discard,
        Local,
        Arg,
        Field,
        Name,
        MethodName,
        MethodBufferField
    } kind = Kind::Discard;
    u8 index = 0;
    const AmlFieldInfo* field = nullptr;
    const struct MethodBufferField* buffer_field = nullptr;
    u16 node = 0; // MethodName: arena index of its value
    char name_path[64] = {};
};

bool ReadTarget(const u8* p, u32 len, u32& pos, EvalState& st, Target& tgt)
{
    if (pos >= len)
        return false;
    const u8 op = p[pos];
    if (op == 0x00) // NullName — discard
    {
        ++pos;
        tgt.kind = Target::Kind::Discard;
        return true;
    }
    if (op >= 0x60 && op <= 0x67)
    {
        ++pos;
        tgt.kind = Target::Kind::Local;
        tgt.index = op - 0x60;
        return true;
    }
    if (op >= 0x68 && op <= 0x6E)
    {
        ++pos;
        tgt.kind = Target::Kind::Arg;
        tgt.index = op - 0x68;
        return true;
    }
    // NameString → must resolve to a writable FieldUnit for v0.
    NameRef nr;
    u32 c = 0;
    if (!ReadNameRef(p + pos, len - pos, &nr, &c))
        return false;
    pos += c;
    if (const char* seg = MethodLocalSeg(nr))
    {
        if (const MethodBufferField* f = FindMethodBufferField(st, seg))
        {
            tgt.kind = Target::Kind::MethodBufferField;
            tgt.buffer_field = f;
            return true;
        }
        if (const MethodName* n = FindMethodName(st, seg))
        {
            tgt.kind = Target::Kind::MethodName;
            tgt.node = n->node;
            return true;
        }
    }
    char abs[64];
    for (u32 trim = 0;; ++trim)
    {
        if (!ResolveAbsolute(st.scope, nr, trim, abs, sizeof(abs)))
            break;
        const AmlFieldInfo* fi = AmlFieldFind(abs);
        if (fi != nullptr)
        {
            tgt.kind = Target::Kind::Field;
            tgt.field = fi;
            return true;
        }
        if (const AmlNamespaceEntry* ne = AmlNamespaceFind(abs); ne != nullptr && ne->kind == AmlObjectKind::Name)
        {
            tgt.kind = Target::Kind::Name;
            StrCopy(tgt.name_path, abs, sizeof(tgt.name_path));
            return true;
        }
        if (nr.root || nr.caret || StrLen(abs) <= 1)
            break;
    }
    tgt.kind = Target::Kind::Discard; // unresolved / Method / device: accept + drop
    return true;
}

void StoreToTarget(const Target& tgt, const AmlValue& v, EvalState& st)
{
    if (st.arena.stopped)
        return; // `v` may come from an operand that was never evaluated
    switch (tgt.kind)
    {
    case Target::Kind::Local:
        st.locals[tgt.index] = v;
        break;
    case Target::Kind::Arg:
        // Args are by-value copies in our model; writing one is legal
        // AML and observable within the method only. Refuse stores past
        // the active argument count so malformed bytecode cannot scribble
        // outside `st.args[0..st.argc-1]`.
        if (tgt.index < st.argc)
        {
            st.args[tgt.index] = v;
        }
        break;
    case Target::Kind::Field:
        FieldWrite(tgt.field, AsInteger(v), &st.arena, st.region_eval_depth);
        break;
    case Target::Kind::Name:
        if (v.type == AmlType::Integer || v.type == AmlType::Buffer)
        {
            if (!NameOverlaySet(tgt.name_path, AsInteger(v)))
                KLOG_WARN("acpi/aml", "Store to Name dropped: Name overlay table full");
        }
        break;
    case Target::Kind::MethodName:
        st.arena.nodes[tgt.node] = v;
        break;
    case Target::Kind::MethodBufferField:
        if (!WriteMethodBufferField(st, *tgt.buffer_field, v))
            KLOG_WARN("acpi/aml", "Store to a buffer field outside its buffer dropped");
        break;
    case Target::Kind::Discard:
    default:
        break;
    }
}

// The DataRefObject of a Name outside the method. Out of line: its EvalState
// is about 4.6 KiB, which a method call through ResolveNameValue must not carry.
#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool EvalNameObject(const AmlNamespaceEntry* e, const u8* body, u32 blen, const char* path, const EvalState& st,
                    AmlValue& out)
{
    const LiveName live(st.arena, e);
    u32 sp = 0;
    EvalState sub{st.arena, path, st.args, st.argc};
    sub.depth = st.depth;
    sub.region_eval_depth = st.region_eval_depth;
    return EvalTermArg(body, blen, sp, sub, out);
}

// Resolve a NameString operand to a value: Method → invoke; Field →
// read; Name → decode its DataRefObject; otherwise Uninit.
bool ResolveNameValue(const NameRef& nr, EvalState& st, const u8* p, u32 len, u32& pos, AmlValue& out)
{
    if (const char* seg = MethodLocalSeg(nr))
    {
        if (const MethodBufferField* f = FindMethodBufferField(st, seg))
            return ReadMethodBufferField(st, *f, out);
        if (const MethodName* n = FindMethodName(st, seg))
        {
            out = st.arena.nodes[n->node];
            return true;
        }
    }
    char abs[64];
    for (u32 trim = 0;; ++trim)
    {
        if (!ResolveAbsolute(st.scope, nr, trim, abs, sizeof(abs)))
            break;
        if (const AmlFieldInfo* fi = AmlFieldFind(abs))
        {
            u64 v = 0;
            const bool ok = FieldRead(fi, &v, &st.arena, st.region_eval_depth);
            if (!ok && st.region_eval_depth > 0u)
                return false;
            out = AmlValue::Int(ok ? v : ~0ULL);
            return true;
        }
        if (const AmlNamespaceEntry* e = AmlNamespaceFind(abs))
        {
            if (e->kind == AmlObjectKind::Method)
                return InvokeMethod(abs, e, st, p, len, pos, out);
            // Name: decode its value via a one-shot mini-eval of the
            // DataRefObject sitting at the recorded aml_offset.
            u64 overlaid = 0;
            if (NameOverlayGet(abs, overlaid))
            {
                out = AmlValue::Int(overlaid);
                return true;
            }
            const u8* body = nullptr;
            u32 blen = 0;
            if (AmlNameValue(e, &body, &blen))
                return EvalNameObject(e, body, blen, abs, st, out);
            out = AmlValue{};
            return true;
        }
        if (nr.root || nr.caret || StrLen(abs) <= 1)
            break;
    }
    out = AmlValue{}; // unresolved → Uninit (caller decides)
    return true;
}

// Resolve a Notify() SuperName to the canonical path of an existing
// namespace object (any kind: Device, ThermalZone, Processor, ...), using
// the same upward scope search as ResolveNameValue. Never evaluates the
// object (a Method name must not be invoked by Notify). False when the
// name resolves to nothing.
bool ResolveNotifyTarget(const NameRef& nr, const EvalState& st, char* out, u32 cap)
{
    char abs[64];
    for (u32 trim = 0;; ++trim)
    {
        if (!ResolveAbsolute(st.scope, nr, trim, abs, sizeof(abs)))
            break;
        if (AmlNamespaceFind(abs) != nullptr)
        {
            StrCopy(out, abs, cap);
            return true;
        }
        if (nr.root || nr.caret || StrLen(abs) <= 1)
            break;
    }
    return false;
}

bool ReadIntArg(const u8* p, u32 len, u32& pos, EvalState& st, u64& v)
{
    AmlValue a;
    if (!EvalTermArg(p, len, pos, st, a))
        return false;
    v = AsInteger(a);
    return true;
}

bool IsNameStart(u8 c)
{
    return c == '\\' || c == '^' || c == 0x2E || c == 0x2F || IsLeadNameChar(c);
}

// ML-04: RAII depth guard — bumps st.arena.expr_depth on entry and restores it on
// every exit (EvalTermArg has ~40 return points). Over the cap -> bail false.
struct ExprDepthGuard
{
    EvalState& st;
    bool ok;
    explicit ExprDepthGuard(EvalState& s)
        : st(s), ok(s.arena.Within(++s.arena.expr_depth, kMaxExprDepth) && s.arena.Step())
    {
    }
    ~ExprDepthGuard() { --st.arena.expr_depth; }
};

struct TermDepthGuard
{
    EvalState& st;
    bool ok;
    explicit TermDepthGuard(EvalState& s)
        : st(s), ok(s.arena.Within(++s.arena.term_depth, kMaxTermDepth) && s.arena.HasStack())
    {
    }
    ~TermDepthGuard() { --st.arena.term_depth; }
};

// The four helpers below hold AmlValue copies (about 280 bytes each). They
// stay out of line so EvalTermArg / ExecTermList, which recurse, do not carry
// those copies in every frame.

#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool EvalValuesEqual(const u8* p, u32 len, u32& pos, EvalState& st, bool& equal)
{
    AmlValue a;
    AmlValue b;
    if (!EvalTermArg(p, len, pos, st, a) || !EvalTermArg(p, len, pos, st, b))
        return false;
    equal = AmlValuesEqual(a, b);
    return true;
}

#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool EvalConcatenateResTemplate(const u8* p, u32 len, u32& pos, EvalState& st, AmlValue& out)
{
    AmlValue a;
    AmlValue b;
    if (!EvalTermArg(p, len, pos, st, a) || !EvalTermArg(p, len, pos, st, b))
        return false;
    Target t;
    if (!ReadTarget(p, len, pos, st, t) || !JoinResourceTemplates(a, b, out))
        return false;
    StoreToTarget(t, out, st);
    return true;
}

// Name(NameSeg, DataRefObject) inside a method; p[pos] is past the NameOp.
#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool ExecDeclareName(const u8* p, u32 len, u32& pos, EvalState& st)
{
    NameRef nr;
    u32 c = 0;
    if (!ReadNameRef(p + pos, len - pos, &nr, &c))
        return false;
    pos += c;
    const char* seg = MethodLocalSeg(nr);
    AmlValue v;
    return seg != nullptr && EvalTermArg(p, len, pos, st, v) && DeclareMethodName(st, seg, v);
}

// Create{Bit,Byte,Word,DWord,QWord}Field(Source, Index, Name) and
// CreateField(Source, BitIndex, NumBits, Name). `fixed_bits` 0 = CreateField.
// GAP: a field on a Name outside the method edits a copy that ends with the
// call, and a field declared in a device body is not modelled -- revisit
// together with running _INI, the only place that needs either.
#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool ExecCreateField(const u8* p, u32 len, u32& pos, EvalState& st, u32 fixed_bits)
{
    if (pos >= len || st.buffer_field_count >= kMaxMethodBufferFields)
        return false;
    MethodBufferField f{};
    const u8 op = p[pos];
    if (op >= 0x60 && op <= 0x67)
    {
        f.source = MethodBufferField::Source::Local;
        f.index = static_cast<u16>(op - 0x60);
        ++pos;
    }
    else if (op >= 0x68 && op <= 0x6E)
    {
        f.source = MethodBufferField::Source::Arg;
        f.index = static_cast<u16>(op - 0x68);
        ++pos;
    }
    else
    {
        NameRef nr;
        u32 c = 0;
        if (!ReadNameRef(p + pos, len - pos, &nr, &c) || nr.seg_count == 0)
            return false;
        const char* seg = nr.segs[nr.seg_count - 1];
        if (MethodLocalSeg(nr) == nullptr || FindMethodName(st, seg) == nullptr)
        {
            AmlValue v;
            if (!EvalTermArg(p, len, pos, st, v) || !DeclareMethodName(st, seg, v))
                return false;
        }
        else
        {
            pos += c;
        }
        f.source = MethodBufferField::Source::Node;
        f.index = FindMethodName(st, seg)->node;
    }

    u64 index = 0;
    u64 bits = fixed_bits;
    if (!ReadIntArg(p, len, pos, st, index) || (fixed_bits == 0u && !ReadIntArg(p, len, pos, st, bits)))
        return false;
    constexpr u64 kMaxBits = static_cast<u64>(kAmlBufCap) * 8u;
    if (index > kMaxBits || bits == 0u || bits > kMaxBits)
        return false;
    // CreateField and CreateBitField count in bits, the others in bytes.
    f.bit_offset = static_cast<u32>(fixed_bits <= 1u ? index : index * 8u);
    f.bit_width = static_cast<u32>(bits);

    NameRef name;
    u32 nc = 0;
    if (!ReadNameRef(p + pos, len - pos, &name, &nc) || MethodLocalSeg(name) == nullptr)
        return false;
    pos += nc;
    if (!MethodBufferFieldInRange(*MethodBufferFieldSource(st, f), f))
        return false;
    StrCopy(f.seg, name.segs[0], sizeof(f.seg));
    st.buffer_fields[st.buffer_field_count++] = f;
    return true;
}

// EvalTermArg recurses, and in the debug kernel each AmlValue in its frame,
// temporaries included, costs about 330 bytes. So it holds none: results are
// written in place, and the cases that need a copy live in their own function.
#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
void ClearValue(AmlValue& v)
{
    v = AmlValue{};
}

#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
void SetInt(AmlValue& v, u64 integer)
{
    v = AmlValue::Int(integer);
}

// Operators with one source: Store and CopyObject (values are copies in this
// model, so the two do the same), SizeOf, DerefOf, ObjectType, ToInteger,
// ToString (which has a length operand as well), and ToBuffer / ToHexString /
// ToDecimalString as the identity (callers on this path want the bytes).
#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool EvalOneSource(u8 op, const u8* p, u32 len, u32& pos, EvalState& st, AmlValue& out)
{
    AmlValue v;
    if (!EvalTermArg(p, len, pos, st, v))
        return false;
    if (op == 0x87) // SizeOf
    {
        SetInt(out, v.type == AmlType::Package                                 ? v.pkg_count
                    : (v.type == AmlType::Buffer || v.type == AmlType::String) ? v.len
                                                                               : 8);
        return true;
    }
    if (op == 0x8E) // ObjectType
    {
        SetInt(out, v.type == AmlType::Integer   ? 1
                    : v.type == AmlType::String  ? 2
                    : v.type == AmlType::Buffer  ? 3
                    : v.type == AmlType::Package ? 4
                                                 : 0);
        return true;
    }
    if (op == 0x83) // DerefOf
    {
        out = v;
        return true;
    }
    u64 limit = 0;
    if (op == 0x9C && !ReadIntArg(p, len, pos, st, limit)) // ToString(Source, LengthArg, Target)
        return false;
    Target t;
    if (!ReadTarget(p, len, pos, st, t))
        return false;
    if (op == 0x99) // ToInteger
    {
        SetInt(out, AsInteger(v));
    }
    else if (op == 0x9C && (v.type == AmlType::Buffer || v.type == AmlType::String))
    {
        // Up to LengthArg characters (Ones: no limit), or up to the first NUL.
        // The last byte stays 0, as in every string here.
        ClearValue(out);
        out.type = AmlType::String;
        for (; out.len < v.len && out.len < limit && out.len + 1u < kAmlBufCap && v.bytes[out.len] != 0u; ++out.len)
            out.bytes[out.len] = v.bytes[out.len];
    }
    else
    {
        out = v;
    }
    StoreToTarget(t, out, st);
    return true;
}

#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool EvalIndex(const u8* p, u32 len, u32& pos, EvalState& st, AmlValue& out)
{
    AmlValue src;
    if (!EvalTermArg(p, len, pos, st, src))
        return false;
    u64 idx = 0;
    if (!ReadIntArg(p, len, pos, st, idx))
        return false;
    Target t;
    if (!ReadTarget(p, len, pos, st, t))
        return false;
    if (src.type == AmlType::Package && idx < src.pkg_count)
        out = st.arena.nodes[src.pkg_first + idx];
    else if ((src.type == AmlType::Buffer || src.type == AmlType::String) && idx < src.len)
        SetInt(out, src.bytes[idx]);
    else
        ClearValue(out);
    StoreToTarget(t, out, st);
    return true;
}

// EvalTermArg — decode and evaluate one TermArg at p[pos], advance pos.
bool EvalTermArg(const u8* p, u32 len, u32& pos, EvalState& st, AmlValue& out)
{
    ExprDepthGuard guard(st);
    if (!guard.ok)
        return false;
    if (pos >= len)
        return false;
    const u8 op = p[pos++];

    // Constants.
    if (op == 0x00)
    {
        SetInt(out, 0);
        return true;
    }
    if (op == 0x01)
    {
        SetInt(out, 1);
        return true;
    }
    if (op == 0xFF)
    {
        SetInt(out, ~0ULL);
        return true;
    }
    if (op == 0x0A)
    {
        if (pos >= len)
            return false;
        SetInt(out, p[pos++]);
        return true;
    }
    if (op == 0x0B)
    {
        if (pos + 2 > len)
            return false;
        SetInt(out, u64(p[pos]) | u64(p[pos + 1]) << 8);
        pos += 2;
        return true;
    }
    if (op == 0x0C)
    {
        if (pos + 4 > len)
            return false;
        u64 v = 0;
        for (u32 i = 0; i < 4; ++i)
            v |= u64(p[pos + i]) << (i * 8);
        pos += 4;
        SetInt(out, v);
        return true;
    }
    if (op == 0x0E)
    {
        if (pos + 8 > len)
            return false;
        u64 v = 0;
        for (u32 i = 0; i < 8; ++i)
            v |= u64(p[pos + i]) << (i * 8);
        pos += 8;
        SetInt(out, v);
        return true;
    }
    if (op == 0x0D) // String
    {
        ClearValue(out);
        out.type = AmlType::String;
        u32 i = 0;
        while (pos < len && p[pos] != 0 && i + 1 < kAmlBufCap)
            out.bytes[i++] = p[pos++];
        if (pos >= len)
            return false;
        ++pos; // NUL
        out.bytes[i] = 0;
        out.len = u16(i);
        return true;
    }

    // Arg / Local.
    if (op >= 0x68 && op <= 0x6E)
    {
        const u8 i = op - 0x68;
        if (i < st.argc)
            out = st.args[i];
        else
            ClearValue(out);
        return true;
    }
    if (op >= 0x60 && op <= 0x67)
    {
        out = st.locals[op - 0x60];
        return true;
    }

    // Buffer: PkgLength BufferSize ByteList.
    if (op == 0x11)
    {
        u32 plen = 0, pc = 0;
        if (!ReadPkgLength(p + pos, len - pos, &plen, &pc))
            return false;
        if (plen > len - pos)
            return false;
        const u32 pkg_end = pos + plen;
        pos += pc;
        u64 bufsz = 0;
        if (!ReadIntArg(p, len, pos, st, bufsz))
            return false;
        ClearValue(out);
        out.type = AmlType::Buffer;
        out.len = u16(bufsz > kAmlBufCap ? kAmlBufCap : bufsz);
        u32 i = 0;
        while (pos < pkg_end && i < out.len)
            out.bytes[i++] = p[pos++];
        pos = pkg_end;
        return true;
    }

    // Package / VarPackage.
    if (op == 0x12 || op == 0x13)
    {
        u32 plen = 0, pc = 0;
        if (!ReadPkgLength(p + pos, len - pos, &plen, &pc))
            return false;
        if (plen > len - pos)
            return false;
        const u32 pkg_end = pos + plen;
        pos += pc;
        u64 nelem = 0;
        if (op == 0x12)
        {
            if (pos >= len)
                return false;
            nelem = p[pos++];
        }
        else if (!ReadIntArg(p, len, pos, st, nelem))
            return false;
        ClearValue(out);
        out.type = AmlType::Package;
        out.pkg_count = 0;
        out.pkg_first = st.arena.used;
        // ML-08: reserve all parent element slots up front so they stay
        // contiguous. Evaluating an element may recursively allocate arena
        // slots (a nested Package), which would otherwise push the parent's
        // later elements to non-contiguous indices and make nodes[pkg_first+idx]
        // resolve to a nested child's slot in Index/AmlEvaluatePackageInts.
        const u32 first = st.arena.used;
        for (u64 e = 0; e < nelem; ++e)
        {
            if (st.arena.Alloc() < 0)
                break;
            ++out.pkg_count;
        }
        for (u32 e = 0; e < out.pkg_count && pos < pkg_end; ++e)
        {
            AmlValue& ev = st.arena.nodes[first + e];
            if (!EvalTermArg(p, pkg_end, pos, st, ev))
                ClearValue(ev);
        }
        pos = pkg_end;
        return true;
    }

    // Two-operand arithmetic / bitwise: op A B Target.
    auto binop = [&](u64 (*f)(u64, u64)) -> bool
    {
        u64 a = 0, b = 0;
        if (!ReadIntArg(p, len, pos, st, a) || !ReadIntArg(p, len, pos, st, b))
            return false;
        Target t;
        if (!ReadTarget(p, len, pos, st, t))
            return false;
        SetInt(out, f(a, b));
        StoreToTarget(t, out, st);
        return true;
    };
    switch (op)
    {
    case 0x72:
        return binop([](u64 a, u64 b) { return a + b; });
    case 0x74:
        return binop([](u64 a, u64 b) { return a - b; });
    case 0x77:
        return binop([](u64 a, u64 b) { return a * b; });
    case 0x79:
        return binop([](u64 a, u64 b) { return b >= 64 ? 0 : a << b; });
    case 0x7A:
        return binop([](u64 a, u64 b) { return b >= 64 ? 0 : a >> b; });
    case 0x7B:
        return binop([](u64 a, u64 b) { return a & b; });
    case 0x7C:
        return binop([](u64 a, u64 b) { return ~(a & b); });
    case 0x7D:
        return binop([](u64 a, u64 b) { return a | b; });
    case 0x7E:
        return binop([](u64 a, u64 b) { return ~(a | b); });
    case 0x7F:
        return binop([](u64 a, u64 b) { return a ^ b; });
    case 0x85:
        return binop([](u64 a, u64 b) { return b ? a % b : 0; });
    default:
        break;
    }

    // Divide: Divide Dividend Divisor Remainder Quotient.
    if (op == 0x78)
    {
        u64 a = 0, b = 0;
        if (!ReadIntArg(p, len, pos, st, a) || !ReadIntArg(p, len, pos, st, b))
            return false;
        Target rem, quo;
        if (!ReadTarget(p, len, pos, st, rem) || !ReadTarget(p, len, pos, st, quo))
            return false;
        const u64 q = b ? a / b : 0;
        const u64 r = b ? a % b : 0;
        SetInt(out, r);
        StoreToTarget(rem, out, st);
        SetInt(out, q);
        StoreToTarget(quo, out, st);
        return true;
    }

    // Not (1 operand + Target), FindSetLeft/RightBit.
    if (op == 0x80 || op == 0x81 || op == 0x82)
    {
        u64 a = 0;
        if (!ReadIntArg(p, len, pos, st, a))
            return false;
        Target t;
        if (!ReadTarget(p, len, pos, st, t))
            return false;
        u64 r = 0;
        if (op == 0x80)
            r = ~a;
        else if (op == 0x81)
        {
            for (int i = 63; i >= 0; --i)
                if (a & (1ULL << i))
                {
                    r = u64(i) + 1;
                    break;
                }
        }
        else
        {
            for (int i = 0; i < 64; ++i)
                if (a & (1ULL << i))
                {
                    r = u64(i) + 1;
                    break;
                }
        }
        SetInt(out, r);
        StoreToTarget(t, out, st);
        return true;
    }

    // Increment / Decrement (SuperName, read-modify-write).
    if (op == 0x75 || op == 0x76)
    {
        const u32 save = pos;
        u64 cur = 0;
        if (!ReadIntArg(p, len, pos, st, cur))
            return false;
        const u64 nv = op == 0x75 ? cur + 1 : cur - 1;
        pos = save;
        Target t;
        if (!ReadTarget(p, len, pos, st, t))
            return false;
        SetInt(out, nv);
        StoreToTarget(t, out, st);
        return true;
    }

    // ConcatenateResTemplate(Source1, Source2, Target).
    if (op == 0x84)
        return EvalConcatenateResTemplate(p, len, pos, st, out);

    // Logical. LNot (0x92) doubles as a prefix for LNotEqual /
    // LLessEqual / LGreaterEqual (0x92 0x93/0x95/0x94).
    if (op == 0x90 || op == 0x91)
    {
        u64 a = 0, b = 0;
        if (!ReadIntArg(p, len, pos, st, a) || !ReadIntArg(p, len, pos, st, b))
            return false;
        SetInt(out, (op == 0x90 ? (a && b) : (a || b)) ? ~0ULL : 0);
        return true;
    }
    if (op == 0x92)
    {
        if (pos < len && (p[pos] == 0x93 || p[pos] == 0x94 || p[pos] == 0x95))
        {
            const u8 sub = p[pos++];
            if (sub == 0x93)
            {
                bool eq = false;
                if (!EvalValuesEqual(p, len, pos, st, eq))
                    return false;
                SetInt(out, eq ? 0 : ~0ULL);
                return true;
            }
            u64 a = 0, b = 0;
            if (!ReadIntArg(p, len, pos, st, a) || !ReadIntArg(p, len, pos, st, b))
                return false;
            bool r = sub == 0x94 ? (a <= b) : (a >= b);
            SetInt(out, r ? ~0ULL : 0);
            return true;
        }
        u64 a = 0;
        if (!ReadIntArg(p, len, pos, st, a))
            return false;
        SetInt(out, a ? 0 : ~0ULL);
        return true;
    }
    if (op == 0x93)
    {
        bool eq = false;
        if (!EvalValuesEqual(p, len, pos, st, eq))
            return false;
        SetInt(out, eq ? ~0ULL : 0);
        return true;
    }
    if (op == 0x94 || op == 0x95)
    {
        u64 a = 0, b = 0;
        if (!ReadIntArg(p, len, pos, st, a) || !ReadIntArg(p, len, pos, st, b))
            return false;
        bool r = op == 0x94 ? (a > b) : (a < b);
        SetInt(out, r ? ~0ULL : 0);
        return true;
    }

    // Store / CopyObject, SizeOf, DerefOf, ObjectType and the To* conversions.
    if (op == 0x70 || op == 0x9D || op == 0x87 || op == 0x83 || op == 0x8E || (op >= 0x96 && op <= 0x99) || op == 0x9C)
        return EvalOneSource(op, p, len, pos, st, out);

    // Index(Source, Index, Target) -- element of Buffer/Package.
    if (op == 0x88)
        return EvalIndex(p, len, pos, st, out);

    // Extended-opcode TermArgs.
    if (op == 0x5B)
    {
        if (pos >= len)
            return false;
        const u8 ext = p[pos++];
        if (ext == 0x12) // CondRefOf(Source, Target) → bool
        {
            NameRef nr;
            u32 c = 0;
            bool exists = false;
            if (pos < len && IsNameStart(p[pos]) && ReadNameRef(p + pos, len - pos, &nr, &c))
            {
                pos += c;
                char abs[64];
                for (u32 trim = 0; ResolveAbsolute(st.scope, nr, trim, abs, sizeof(abs)); ++trim)
                {
                    if (AmlNamespaceFind(abs) || AmlFieldFind(abs))
                    {
                        exists = true;
                        break;
                    }
                    if (nr.root || nr.caret || StrLen(abs) <= 1)
                        break;
                }
            }
            Target t;
            if (!ReadTarget(p, len, pos, st, t))
                return false;
            SetInt(out, exists ? ~0ULL : 0);
            return true;
        }
        if (ext == 0x23 || ext == 0x27 || ext == 0x21 || ext == 0x22) // Acquire/Release/Stall/Sleep
        {
            // Acquire(mutex, timeout)→bool0; Release(mutex);
            // Stall(us); Sleep(ms) — operands are TermArgs/SuperName.
            if (ext == 0x23)
            {
                u64 mutex = 0;
                (void)ReadIntArg(p, len, pos, st, mutex);
                if (pos + 2 <= len)
                    pos += 2;   // WordData timeout
                SetInt(out, 0); // acquired
                return true;
            }
            if (ext == 0x27)
            {
                u64 mutex = 0;
                (void)ReadIntArg(p, len, pos, st, mutex);
                SetInt(out, 0);
                return true;
            }
            u64 d = 0;
            ReadIntArg(p, len, pos, st, d);
            if (st.arena.stopped)
                return false; // `d` may come from an operand that was never evaluated
            const u64 max_d = (ext == 0x21) ? (~0ULL / 1000ULL) : (~0ULL / 1000000ULL);
            const u64 ns = (d > max_d) ? ~0ULL : (ext == 0x21 ? d * 1000ULL : d * 1000000ULL);
            const u64 capped_ns = ns > 5'000'000'000ULL ? 5'000'000'000ULL : ns;
            if (capped_ns > st.arena.delay_left_ns)
            {
                st.arena.stopped = true;
                KLOG_ONCE_WARN_V("acpi/aml-eval", "evaluation stopped: Sleep / Stall total too long, ns", capped_ns);
                return false;
            }
            st.arena.delay_left_ns -= capped_ns;
#if !defined(DUETOS_HOST_TEST)
            // SpinDeadline, not `while (MonotonicNs() < deadline)`: a
            // frozen or absent clocksource must not hang the AML method.
            const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(capped_ns);
            while (!time::SpinDeadlineExpired(deadline))
            {
                arch::Inb(0x80); // ~1us I/O delay
            }
#else
            (void)capped_ns;
#endif
            SetInt(out, 0);
            return true;
        }
        return false; // other ext opcodes not used as TermArgs in v0
    }

    // NameString → Name / Method / Field.
    if (IsNameStart(op))
    {
        --pos;
        NameRef nr;
        u32 c = 0;
        if (!ReadNameRef(p + pos, len - pos, &nr, &c))
            return false;
        pos += c;
        return ResolveNameValue(nr, st, p, len, pos, out);
    }

    return false; // unknown TermArg opcode → fail (caller falls back)
}

// ExecTermList — run statements in p[begin, end).
bool ExecTermList(const u8* p, u32 len, u32 begin, u32 end, EvalState& st)
{
    TermDepthGuard term_guard(st);
    if (!term_guard.ok)
        return false;
    u32 pos = begin;
    while (pos < end && pos < len)
    {
        if (st.returned || st.brk || st.cont)
            return true;
        if (!st.arena.Step())
            return false;
        const u8 op = p[pos];

        if (op == 0xA4) // Return(TermArg)
        {
            ++pos;
            AmlValue v;
            if (!EvalTermArg(p, len, pos, st, v))
                return false;
            st.retval = v;
            st.returned = true;
            return true;
        }
        if (op == 0xA3 || op == 0xCC) // Noop / BreakPoint
        {
            ++pos;
            continue;
        }
        if (op == 0xA5) // Break
        {
            ++pos;
            st.brk = true;
            return true;
        }
        if (op == 0x9F) // Continue
        {
            ++pos;
            st.cont = true;
            return true;
        }
        if (op == 0xA0) // If(Predicate) { TermList } [Else]
        {
            ++pos;
            u32 plen = 0, pc = 0;
            if (!ReadPkgLength(p + pos, len - pos, &plen, &pc))
                return false;
            if (plen > len - pos)
                return false;
            const u32 if_end = pos + plen;
            pos += pc;
            u64 pred = 0;
            if (!ReadIntArg(p, if_end, pos, st, pred))
                return false;
            if (pred)
            {
                if (!ExecTermList(p, len, pos, if_end, st))
                    return false;
            }
            pos = if_end;
            if (pos < end && p[pos] == 0xA1) // Else
            {
                ++pos;
                u32 elen = 0, ec = 0;
                if (!ReadPkgLength(p + pos, len - pos, &elen, &ec))
                    return false;
                if (elen > len - pos)
                    return false;
                const u32 else_end = pos + elen;
                pos += ec;
                if (!pred)
                {
                    if (!ExecTermList(p, len, pos, else_end, st))
                        return false;
                }
                pos = else_end;
            }
            continue;
        }
        if (op == 0xA1) // stray Else (taken-If path) → skip its package
        {
            ++pos;
            u32 elen = 0, ec = 0;
            if (!ReadPkgLength(p + pos, len - pos, &elen, &ec))
                return false;
            if (elen > len - pos)
                return false;
            pos += elen;
            continue;
        }
        if (op == 0xA2) // While(Predicate) { TermList }
        {
            ++pos;
            u32 wlen = 0, wc = 0;
            if (!ReadPkgLength(p + pos, len - pos, &wlen, &wc))
                return false;
            if (wlen > len - pos)
                return false;
            const u32 w_end = pos + wlen;
            const u32 body0 = pos + wc;
            u32 guard = 0;
            for (;;)
            {
                if (++guard > kMaxLoopPasses)
                    break; // runaway-loop guard
                u32 pp = body0;
                u64 pred = 0;
                if (!ReadIntArg(p, w_end, pp, st, pred))
                    return false;
                if (!pred)
                    break;
                if (!ExecTermList(p, len, pp, w_end, st))
                    return false;
                if (st.returned || st.brk)
                {
                    st.brk = false;
                    break;
                }
                st.cont = false;
            }
            pos = w_end;
            continue;
        }
        if (op == 0x08) // Name(NameSeg, DataRefObject)
        {
            ++pos;
            if (!ExecDeclareName(p, len, pos, st))
                return false;
            continue;
        }
        if ((op >= 0x8A && op <= 0x8D) || op == 0x8F) // Create*Field
        {
            ++pos;
            const u32 bits = op == 0x8A ? 32u : op == 0x8B ? 16u : op == 0x8C ? 8u : op == 0x8D ? 1u : 64u;
            if (!ExecCreateField(p, len, pos, st, bits))
                return false;
            continue;
        }
        if (op == 0x5B && pos + 1 < len && p[pos + 1] == 0x13) // CreateField
        {
            pos += 2;
            if (!ExecCreateField(p, len, pos, st, 0u))
                return false;
            continue;
        }
        if (op == 0x86) // Notify(Object, Value)
        {
            ++pos;
            // NotifyObject is a SuperName. A NameString is resolved to its
            // canonical path without evaluating it; Local/Arg/RefOf object
            // references are not modelled by this interpreter, so they are
            // parsed (to keep `pos` in sync) and the notify is dropped.
            char target[kAcpiNotifyPathCap] = {};
            bool have_target = false;
            if (pos < len && IsNameStart(p[pos]))
            {
                NameRef nr;
                u32 c = 0;
                if (!ReadNameRef(p + pos, len - pos, &nr, &c))
                    return false;
                pos += c;
                have_target = ResolveNotifyTarget(nr, st, target, sizeof(target));
            }
            else
            {
                AmlValue o;
                if (!EvalTermArg(p, len, pos, st, o))
                    return false;
            }
            u64 value = 0;
            if (!ReadIntArg(p, len, pos, st, value))
                return false;
            // Bounded, lock-free enqueue; delivery happens later in process
            // context (AcpiNotifyDrain), never re-entering the caller's locks.
            if (have_target && !st.arena.stopped)
                (void)AcpiNotifyEnqueue(target, static_cast<u32>(value & 0xFFFFFFFFu));
            continue;
        }

        // Otherwise it's an expression-statement (Store, method call,
        // Acquire, arithmetic-with-Target, …). Evaluate + discard.
        AmlValue tmp;
        if (!EvalTermArg(p, len, pos, st, tmp))
            return false;
    }
    return true;
}

bool InvokeMethod(const char* abs_path, const AmlNamespaceEntry* m, EvalState& st, const u8* caller, u32 caller_len,
                  u32& cpos, AmlValue& out)
{
    if (!st.arena.Within(st.depth + 1u, kMaxCallDepth) || !st.arena.HasStack())
        return false;
    const u8* body = nullptr;
    u32 blen = 0;
    u8 margc = 0;
    if (!AmlMethodBody(m, &body, &blen, &margc))
        return false;
    AmlValue callee_args[7] = {};
    for (u8 i = 0; i < margc && i < 7; ++i)
    {
        if (!EvalTermArg(caller, caller_len, cpos, st, callee_args[i]))
            return false;
    }
    EvalState sub{st.arena, abs_path, callee_args, margc};
    sub.depth = st.depth + 1;
    sub.region_eval_depth = st.region_eval_depth;
    if (!ExecTermList(body, blen, 0, blen, sub))
        return false;
    out = sub.returned ? sub.retval : AmlValue{};
    return true;
}

bool EvalComputedRegionBoundsCore(const u8* expr_bytes, u32 expr_len, const char* scope, Arena& arena, u8 depth,
                                  u64* out_base, u64* out_length)
{
    if (expr_bytes == nullptr || expr_len == 0 || out_base == nullptr || out_length == nullptr)
        return false;
    if (depth >= kMaxRegionEvalDepth)
        return false;

    EvalState st{arena, scope != nullptr ? scope : "\\", nullptr, 0};
    st.region_eval_depth = static_cast<u8>(depth + 1u);
    u32 pos = 0;
    AmlValue off_v{};
    if (!EvalTermArg(expr_bytes, expr_len, pos, st, off_v))
        return false;
    AmlValue len_v{};
    if (!EvalTermArg(expr_bytes, expr_len, pos, st, len_v) || arena.stopped)
        return false; // stopped: a bound may come from an operand that was never evaluated
    if ((off_v.type != AmlType::Integer && off_v.type != AmlType::Buffer) ||
        (len_v.type != AmlType::Integer && len_v.type != AmlType::Buffer))
        return false;

    const u64 base = AsInteger(off_v);
    const u64 length = AsInteger(len_v);
    if (length == 0 || base > (~0ULL - length))
        return false;
    *out_base = base;
    *out_length = length;
    return true;
}

// Separate non-inline top-level Arena owner so the compiler never hoists a
// 26 KiB Arena onto the stack frame of recursive `EvalComputedRegionBoundsInArena`.
#if !defined(_MSC_VER)
[[gnu::noinline]]
#endif
bool EvalComputedRegionBoundsTopLevel(const u8* expr_bytes, u32 expr_len, const char* scope, u64* out_base,
                                      u64* out_length)
{
    Arena top_arena;
    return EvalComputedRegionBoundsCore(expr_bytes, expr_len, scope, top_arena, 0u, out_base, out_length) &&
           !top_arena.stopped;
}

// Reuses the caller's Arena when invoked from an active evaluation so nested
// computed-region resolution never stacks 26 KiB Arenas. Allocates a single
// top-level Arena only when called without an enclosing evaluation.
bool EvalComputedRegionBoundsInArena(const u8* expr_bytes, u32 expr_len, const char* scope, Arena* caller_arena,
                                     u8 depth, u64* out_base, u64* out_length)
{
    if (depth >= kMaxRegionEvalDepth)
        return false;
    if (caller_arena != nullptr)
        return EvalComputedRegionBoundsCore(expr_bytes, expr_len, scope, *caller_arena, depth, out_base, out_length);
    return EvalComputedRegionBoundsTopLevel(expr_bytes, expr_len, scope, out_base, out_length);
}

} // namespace

bool AmlEvaluateComputedRegionBounds(const u8* expr_bytes, u32 expr_len, const char* scope, u64* out_base,
                                     u64* out_length)
{
    return EvalComputedRegionBoundsInArena(expr_bytes, expr_len, scope, nullptr, 0u, out_base, out_length);
}

::duetos::core::Result<void> AmlEvaluateRaw(const u8* aml, u32 len, const AmlValue* args, u32 argc, AmlValue* out)
{
    if (aml == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    Arena arena;
    EvalState st{arena, "\\", args, argc};
    if (!ExecTermList(aml, len, 0, len, st) || arena.stopped)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    *out = st.returned ? st.retval : AmlValue{};
    return {};
}

::duetos::core::Result<void> AmlEvaluate(const char* path, const AmlValue* args, u32 argc, AmlValue* out)
{
    if (path == nullptr || out == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *out = AmlValue{};

    if (const AmlFieldInfo* fi = AmlFieldFind(path))
    {
        u64 v = 0;
        if (!FieldRead(fi, &v, nullptr, 0u))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        *out = AmlValue::Int(v);
        return {};
    }

    const AmlNamespaceEntry* e = AmlNamespaceFind(path);
    if (e == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    Arena arena;
    if (e->kind == AmlObjectKind::Method)
    {
        const u8* body = nullptr;
        u32 blen = 0;
        u8 margc = 0;
        if (!AmlMethodBody(e, &body, &blen, &margc))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        AmlValue ca[7] = {};
        for (u8 i = 0; i < margc && i < 7; ++i)
            ca[i] = (i < argc && args) ? args[i] : AmlValue{};
        EvalState st{arena, path, ca, margc};
        if (!ExecTermList(body, blen, 0, blen, st) || arena.stopped)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        *out = st.returned ? st.retval : AmlValue{};
        return {};
    }
    if (e->kind == AmlObjectKind::Name)
    {
        u64 overlaid = 0;
        if (NameOverlayGet(path, overlaid))
        {
            *out = AmlValue::Int(overlaid);
            return {};
        }
        const u8* data = nullptr;
        u32 dlen = 0;
        if (!AmlNameValue(e, &data, &dlen))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        const LiveName live(arena, e);
        EvalState st{arena, path, args, u8(argc > 7 ? 7 : argc)};
        u32 sp = 0;
        if (!EvalTermArg(data, dlen, sp, st, *out) || arena.stopped)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        return {};
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}

bool AmlEvaluateInteger(const char* path, u64* out, const AmlValue* args, u32 argc)
{
    if (out == nullptr)
        return false;
    AmlValue v;
    if (!AmlEvaluate(path, args, argc, &v).has_value())
        return false;
    if (v.type != AmlType::Integer && v.type != AmlType::Buffer)
        return false;
    *out = AsInteger(v);
    return true;
}

namespace
{

// Evaluate `path` to a Package whose elements stay in the caller's `arena`.
bool EvaluatePackage(const char* path, const AmlValue* args, u32 argc, Arena& arena, AmlValue& r)
{
    const AmlNamespaceEntry* e = AmlNamespaceFind(path);
    if (e == nullptr)
        return false;

    if (e->kind == AmlObjectKind::Method)
    {
        const u8* body = nullptr;
        u32 blen = 0;
        u8 margc = 0;
        if (!AmlMethodBody(e, &body, &blen, &margc))
            return false;
        AmlValue ca[7] = {};
        for (u8 i = 0; i < margc && i < 7; ++i)
            ca[i] = (i < argc && args) ? args[i] : AmlValue{};
        EvalState st{arena, path, ca, margc};
        if (!ExecTermList(body, blen, 0, blen, st) || !st.returned || arena.stopped)
            return false;
        r = st.retval;
    }
    else if (e->kind == AmlObjectKind::Name)
    {
        const u8* data = nullptr;
        u32 dlen = 0;
        if (!AmlNameValue(e, &data, &dlen))
            return false;
        const LiveName live(arena, e);
        EvalState st{arena, path, args, u8(argc > 7 ? 7 : argc)};
        u32 sp = 0;
        if (!EvalTermArg(data, dlen, sp, st, r) || arena.stopped)
            return false;
    }
    else
    {
        return false;
    }
    return r.type == AmlType::Package;
}

} // namespace

bool AmlEvaluatePackageInts(const char* path, u64* out, u32 cap, u32* count, const AmlValue* args, u32 argc)
{
    if (path == nullptr || out == nullptr || count == nullptr)
        return false;
    *count = 0;
    Arena arena;
    AmlValue r{};
    if (!EvaluatePackage(path, args, argc, arena, r))
        return false;
    // Arena still alive here — flatten before it dies with this frame.
    const u32 n = r.pkg_count < cap ? r.pkg_count : cap;
    for (u32 i = 0; i < n; ++i)
    {
        const AmlValue& el = arena.nodes[r.pkg_first + i];
        out[i] = (el.type == AmlType::Integer || el.type == AmlType::Buffer) ? AsInteger(el) : 0;
    }
    *count = n;
    return true;
}

bool AmlPackageAnyElement(const char* path, bool (*match)(const AmlValue& element))
{
    if (path == nullptr || match == nullptr)
        return false;
    Arena arena;
    AmlValue r{};
    if (!EvaluatePackage(path, nullptr, 0u, arena, r))
        return false;
    for (u32 i = 0; i < r.pkg_count; ++i)
    {
        if (match(arena.nodes[r.pkg_first + i]))
            return true;
    }
    return false;
}

void AmlEvalSelfTest()
{
    struct Case
    {
        const u8* aml;
        u32 len;
        u64 arg0;
        bool has_arg;
        u64 expect;
        const char* tag;
    };
    // 1. Return(Add(5, 3)) == 8
    static const u8 p1[] = {0xA4, 0x72, 0x0A, 0x05, 0x0A, 0x03, 0x00};
    // 2. If(LEqual(Arg0,1)){Return(0x2A)} Else {Return(0x0D)}
    static const u8 p2[] = {0xA0, 0x07, 0x93, 0x68, 0x01, 0xA4, 0x0A, 0x2A, 0xA1, 0x04, 0xA4, 0x0A, 0x0D};
    // 3. Local0=0; While(LLess(Local0,5)) Local0=Add(Local0,1); Return(Local0) == 5
    static const u8 p3[] = {0x70, 0x00, 0x60, 0xA2, 0x0B, 0x95, 0x60, 0x0A, 0x05,
                            0x70, 0x72, 0x60, 0x01, 0x00, 0x60, 0xA4, 0x60};
    // 4. Return(Index(Package(2){7,9}, 1)) == 9
    static const u8 p4[] = {0xA4, 0x88, 0x12, 0x06, 0x02, 0x0A, 0x07, 0x0A, 0x09, 0x01, 0x00};
    // ML-08: 5. Return(Index(Package(2){Package(1){5}, 9}, 1)) == 9 — a nested
    // Package as a non-last element must not shift the parent's later slots.
    static const u8 p5[] = {0xA4, 0x88, 0x12, 0x09, 0x02, 0x12, 0x04, 0x01, 0x0A, 0x05, 0x0A, 0x09, 0x01, 0x00};
    const Case cases[] = {
        {p1, sizeof(p1), 0, false, 8, "add"},           {p2, sizeof(p2), 1, true, 0x2A, "if-true"},
        {p2, sizeof(p2), 0, true, 0x0D, "if-false"},    {p3, sizeof(p3), 0, false, 5, "while"},
        {p4, sizeof(p4), 0, false, 9, "package-index"}, {p5, sizeof(p5), 0, false, 9, "nested-package-index"},
    };
    for (const Case& c : cases)
    {
        AmlValue a0 = AmlValue::Int(c.arg0);
        AmlValue r;
        const auto rr = AmlEvaluateRaw(c.aml, c.len, c.has_arg ? &a0 : nullptr, c.has_arg ? 1 : 0, &r);
        if (!rr.has_value() || r.type != AmlType::Integer || r.integer != c.expect)
        {
            arch::SerialWrite("[acpi/aml-eval] selftest FAIL: ");
            arch::SerialWrite(c.tag);
            arch::SerialWrite(" got=");
            arch::SerialWriteHex(r.integer);
            arch::SerialWrite(" want=");
            arch::SerialWriteHex(c.expect);
            arch::SerialWrite("\n");
            core::PanicWithValue("acpi/aml-eval", "method-interpreter selftest failed", r.integer);
        }
    }
    // Validate SystemMemory planning invariants (direct-map boundary, >4 GiB
    // page-boundary straddling, overflow and invalid-width rejection).
    {
        const AmlSystemMemoryPlan p_low = AmlPlanSystemMemoryAccess(0x00100000ULL, 32u, mm::kDirectMapBytes);
        if (!p_low.valid || !p_low.use_direct_map || p_low.page_count != 1u || p_low.width_bytes != 4u)
            core::Panic("acpi/aml-eval", "selftest: SystemMemory <1 GiB plan wrong");

        const AmlSystemMemoryPlan p_cross_dm =
            AmlPlanSystemMemoryAccess(mm::kDirectMapBytes - 2ULL, 32u, mm::kDirectMapBytes);
        if (!p_cross_dm.valid || p_cross_dm.use_direct_map || p_cross_dm.page_count != 2u ||
            p_cross_dm.page_base != (mm::kDirectMapBytes - kAmlPageSize) ||
            p_cross_dm.second_page_base != mm::kDirectMapBytes)
            core::Panic("acpi/aml-eval", "selftest: SystemMemory direct-map boundary straddle wrong");

        const AmlSystemMemoryPlan p_hi = AmlPlanSystemMemoryAccess(0x0000000100000FFEULL, 32u, mm::kDirectMapBytes);
        if (!p_hi.valid || p_hi.use_direct_map || p_hi.page_count != 2u || p_hi.page_base != 0x0000000100000000ULL ||
            p_hi.second_page_base != 0x0000000100001000ULL)
            core::Panic("acpi/aml-eval", "selftest: SystemMemory >4 GiB straddle plan wrong");

        if (AmlPlanSystemMemoryAccess(0xFFFFFFFFFFFFFFFCULL, 64u, mm::kDirectMapBytes).valid ||
            AmlPlanSystemMemoryAccess(kMaxPhysAddr, 8u, mm::kDirectMapBytes).valid ||
            AmlPlanSystemMemoryAccess(0x1000ULL, 0u, mm::kDirectMapBytes).valid ||
            AmlPlanSystemMemoryAccess(0x1000ULL, 12u, mm::kDirectMapBytes).valid ||
            AmlPlanSystemMemoryAccess(0x1000ULL, 128u, mm::kDirectMapBytes).valid)
            core::Panic("acpi/aml-eval", "selftest: SystemMemory invalid plan accepted");
    }

    arch::SerialWrite(
        "[acpi/aml-eval] selftest PASS (6 programs: add/if/while/package/nested-package + namespace methods=");
    arch::SerialWriteHex(AmlNamespaceCountByKind(AmlObjectKind::Method));
    arch::SerialWrite(")\n");
    KLOG_INFO_V("acpi/aml-eval", "selftest PASS — namespace method count",
                AmlNamespaceCountByKind(AmlObjectKind::Method));
}

void AmlRegionSelfTest()
{
    // 1. Computed OperationRegion bounds: Add(0x1000, 0x20), Add(0x30, 0x10) -> base=0x1020, len=0x40
    static const u8 kGoodExpr[] = {
        0x72, 0x0B, 0x00, 0x10, 0x0A, 0x20, 0x00, // Add(0x1000, 0x20, NullName)
        0x72, 0x0A, 0x30, 0x0A, 0x10, 0x00,       // Add(0x30, 0x10, NullName)
    };
    u64 base = 0;
    u64 length = 0;
    if (!AmlEvaluateComputedRegionBounds(kGoodExpr, sizeof(kGoodExpr), "\\", &base, &length) || base != 0x1020ULL ||
        length != 0x40ULL)
        core::Panic("acpi/aml-eval", "AmlRegionSelfTest: computed bounds evaluation failed");

    // 2. Reject zero-length computed region.
    static const u8 kZeroLenExpr[] = {0x0B, 0x00, 0x20, 0x00}; // base=0x2000, len=0
    if (AmlEvaluateComputedRegionBounds(kZeroLenExpr, sizeof(kZeroLenExpr), "\\", &base, &length))
        core::Panic("acpi/aml-eval", "AmlRegionSelfTest: zero-length computed region accepted");

    // 3. Reject 64-bit wraparound [base, base+length).
    static const u8 kOverflowExpr[] = {
        0xFF, // Ones (~0ULL)
        0x0A,
        0x10, // length 16 -> wraps u64
    };
    if (AmlEvaluateComputedRegionBounds(kOverflowExpr, sizeof(kOverflowExpr), "\\", &base, &length))
        core::Panic("acpi/aml-eval", "AmlRegionSelfTest: overflowing computed region accepted");

    // 4. Verify PNP0C09 _CRS IO-port resource template parser.
    static const u8 kCrs[] = {
        0x47, 0x01, 0x62, 0x00, 0x62, 0x00, 0x01, 0x01, // IO 0x62 len 1
        0x4B, 0x66, 0x00, 0x01,                         // FixedIO 0x66 len 1
        0x79, 0x00,                                     // EndTag
    };
    u16 ports[4] = {};
    u32 count = 0;
    if (!AmlParseCrsIoPorts(kCrs, sizeof(kCrs), ports, 4, &count) || count != 2 || ports[0] != 0x62 || ports[1] != 0x66)
        core::Panic("acpi/aml-eval", "AmlRegionSelfTest: _CRS IO-port decode failed");

    arch::SerialWrite("[acpi/aml-region] selftest PASS\n");
    KLOG_INFO("acpi/aml-eval", "AmlRegionSelfTest PASS");
}

#if defined(DUETOS_HOST_TEST)
void AmlSetHostMmioHooks(AmlHostMapPageFn map_fn, AmlHostRemapPageFn remap_fn, void* ctx)
{
    g_host_map_fn = map_fn;
    g_host_remap_fn = remap_fn;
    g_host_mmio_ctx = ctx;
}

void AmlSetHostRegionExprHook(AmlHostRegionExprFn fn, void* ctx)
{
    g_host_region_expr_fn = fn;
    g_host_region_expr_ctx = ctx;
}

void AmlSetHostForbiddenMmioHook(AmlHostForbiddenMmioFn fn, void* ctx)
{
    g_host_forbidden_fn = fn;
    g_host_forbidden_ctx = ctx;
}

void AmlResetHostMmioCache()
{
    g_aml_mmio_cache.Reset();
}

void AmlResetHostNameOverlay()
{
    NameOverlayGuard g;
    for (NameOverlaySlot& slot : g_name_overlay)
        slot = NameOverlaySlot{};
    g_name_overlay_dropped = 0u;
}

AmlHostMmioCacheStats AmlGetHostMmioCacheStats()
{
    const auto s = g_aml_mmio_cache.ReadStats();
    return AmlHostMmioCacheStats{
        .hits = s.hits,
        .misses = s.misses,
        .fresh_maps = s.fresh_maps,
        .evictions = s.evictions,
        .live_slots = s.live_slots,
    };
}
#endif

} // namespace duetos::acpi
