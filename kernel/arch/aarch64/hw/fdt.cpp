#include "arch/aarch64/hw/fdt.h"

#include "arch/aarch64/hw/hw.h"

/*
 * DuetOS - minimal FDT reader (see fdt.h).
 *
 * Format reference: Devicetree Specification v0.4, chapter 5 (flattened
 * devicetree blob). All multi-byte fields are big-endian; tokens and
 * property values are 4-byte aligned within the structure block.
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kFdtMagic = 0xD00DFEEDu;
constexpr u32 kTokBeginNode = 1;
constexpr u32 kTokEndNode = 2;
constexpr u32 kTokProp = 3;
constexpr u32 kTokNop = 4;
constexpr u32 kTokEnd = 9;
constexpr u32 kMaxDepth = 16;
constexpr u32 kHeaderSize = 40;
// Refuse absurd blobs: QEMU virt's is ~1 MiB padded, real boards < 512 KiB.
constexpr u32 kMaxBlobSize = 16u * 1024u * 1024u;

u32 Be32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

u64 Be64(const u8* p)
{
    return (static_cast<u64>(Be32(p)) << 32) | Be32(p + 4);
}

u32 Align4(u32 v)
{
    return (v + 3u) & ~3u;
}

bool StrEq(const char* a, const char* b)
{
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

bool StartsWith(const char* s, const char* prefix)
{
    while (*prefix != '\0')
    {
        if (*s != *prefix)
        {
            return false;
        }
        ++s;
        ++prefix;
    }
    return true;
}

// `list` is a property value made of NUL-terminated strings back to back.
bool StringListContains(const u8* list, u32 len, const char* want)
{
    u32 i = 0;
    while (i < len)
    {
        const char* s = reinterpret_cast<const char*>(list + i);
        u32 n = 0;
        while (i + n < len && list[i + n] != 0)
        {
            ++n;
        }
        if (i + n >= len)
        {
            return false; // unterminated entry
        }
        if (StrEq(s, want))
        {
            return true;
        }
        i += n + 1;
    }
    return false;
}

bool ReadCells(const u8* p, u32 cells, u64* out)
{
    if (cells == 1)
    {
        *out = Be32(p);
        return true;
    }
    if (cells == 2)
    {
        *out = Be64(p);
        return true;
    }
    return false;
}

struct Node
{
    const char* name;
    u32 addr_cells; // as declared by THIS node, for its children
    u32 size_cells;
    const u8* reg;
    u32 reg_len;
    const u8* compat;
    u32 compat_len;
    const u8* interrupts;
    u32 interrupts_len;
    const u8* method;
    u32 method_len;
    const u8* enable_method;
    u32 enable_method_len;
    const u8* ranges;
    u32 ranges_len;
    const u8* bus_range;
    u32 bus_range_len;
    const u8* interrupt_map;
    u32 interrupt_map_len;
    const u8* interrupt_map_mask;
    u32 interrupt_map_mask_len;
    const u8* msi_map;
    u32 msi_map_len;
    u32 phandle;         // 0 = none
    u32 interrupt_cells; // #interrupt-cells, 0 = absent
    bool addr_cells_set; // #address-cells present on this node
    bool is_memory;
    bool is_cpu;
};

void ResetNode(Node* n, const char* name)
{
    n->name = name;
    n->addr_cells = 2; // Devicetree spec defaults
    n->size_cells = 1;
    n->reg = nullptr;
    n->reg_len = 0;
    n->compat = nullptr;
    n->compat_len = 0;
    n->interrupts = nullptr;
    n->interrupts_len = 0;
    n->method = nullptr;
    n->method_len = 0;
    n->enable_method = nullptr;
    n->enable_method_len = 0;
    n->ranges = nullptr;
    n->ranges_len = 0;
    n->bus_range = nullptr;
    n->bus_range_len = 0;
    n->interrupt_map = nullptr;
    n->interrupt_map_len = 0;
    n->interrupt_map_mask = nullptr;
    n->interrupt_map_mask_len = 0;
    n->msi_map = nullptr;
    n->msi_map_len = 0;
    n->phandle = 0;
    n->interrupt_cells = 0;
    n->addr_cells_set = false;
    n->is_memory = false;
    n->is_cpu = false;
}

// Decode reg tuple `index` of `n` using the parent's cell sizes.
bool RegTuple(const Node& n, const Node& parent, u32 index, PhysRange* out)
{
    const u32 ac = parent.addr_cells;
    const u32 sc = parent.size_cells;
    if (n.reg == nullptr || ac == 0 || ac > 2 || sc > 2)
    {
        return false;
    }
    const u32 tuple = (ac + sc) * 4u;
    if (tuple == 0 || static_cast<u64>(index + 1u) * tuple > n.reg_len)
    {
        return false;
    }
    const u8* p = n.reg + index * tuple;
    u64 base = 0;
    u64 size = 0;
    if (!ReadCells(p, ac, &base))
    {
        return false;
    }
    if (sc != 0 && !ReadCells(p + ac * 4u, sc, &size))
    {
        return false;
    }
    out->base = base;
    out->size = size;
    return true;
}

u32 RegTupleCount(const Node& n, const Node& parent)
{
    const u32 tuple = (parent.addr_cells + parent.size_cells) * 4u;
    return (n.reg == nullptr || tuple == 0) ? 0u : n.reg_len / tuple;
}

void AddReserved(PlatformInfo* out, u64 base, u64 size)
{
    if (size == 0)
    {
        return;
    }
    if (out->reserved_count >= PlatformInfo::kMaxReserved)
    {
        out->reserved_overflow = true;
        return;
    }
    out->reserved[out->reserved_count++] = PhysRange{base, size};
}

// GIC interrupt specifier (3 cells: type, number, flags) -> INTID.
u32 GicSpecToIntId(const u8* spec)
{
    const u32 type = Be32(spec);
    const u32 num = Be32(spec + 4);
    return (type == 1u) ? num + 16u : num + 32u; // 1 = PPI, 0 = SPI
}

// What the interrupt-map decode needs from two nodes that can appear in
// either order in the blob (QEMU virt emits the PCIe node before the GIC).
struct Deferred
{
    const u8* imap;
    u32 imap_len;
    const u8* imap_mask;
    u32 imap_mask_len;
    u32 pci_addr_cells;
    u32 pci_interrupt_cells;
    u32 gic_phandle;
    u32 gic_addr_cells; // 0 when the GIC node has no #address-cells
    u32 gic_interrupt_cells;
};

bool IsGicV2Compat(const Node& n)
{
    return n.compat != nullptr && (StringListContains(n.compat, n.compat_len, "arm,cortex-a15-gic") ||
                                   StringListContains(n.compat, n.compat_len, "arm,gic-400") ||
                                   StringListContains(n.compat, n.compat_len, "arm,cortex-a7-gic"));
}

bool IsGicV3Compat(const Node& n)
{
    return n.compat != nullptr && StringListContains(n.compat, n.compat_len, "arm,gic-v3");
}

// interrupt-map entry: child unit address (pci #address-cells = 3), child
// interrupt specifier (pci #interrupt-cells = 1), parent phandle, parent
// unit address (GIC #address-cells), parent specifier (GIC
// #interrupt-cells = 3: type, number, flags). Devicetree spec 2.4.3.
void DecodePciInterruptMap(const Deferred& d, PlatformInfo* out)
{
    if (d.imap == nullptr || d.gic_phandle == 0 || d.pci_addr_cells != 3 || d.pci_interrupt_cells != 1 ||
        d.gic_interrupt_cells != 3 || d.gic_addr_cells > 2)
    {
        return;
    }
    if (d.imap_mask != nullptr && d.imap_mask_len == 16u)
    {
        for (u32 i = 0; i < 4; ++i)
        {
            out->pci_intmap_mask[i] = Be32(d.imap_mask + 4u * i);
        }
    }
    else
    {
        for (u32 i = 0; i < 4; ++i)
        {
            out->pci_intmap_mask[i] = 0xFFFFFFFFu;
        }
    }
    const u32 entry = (3u + 1u + 1u + d.gic_addr_cells + 3u) * 4u;
    for (u32 off = 0; off + entry <= d.imap_len && out->pci_intmap_count < PlatformInfo::kMaxPciIntMap; off += entry)
    {
        const u8* e = d.imap + off;
        if (Be32(e + 16) != d.gic_phandle)
        {
            out->pci_intmap_count = 0; // a parent we cannot size: decode nothing
            return;
        }
        const u8* spec = e + 20u + 4u * d.gic_addr_cells;
        const u32 flags = Be32(spec + 8) & 0xFu;
        PciIntMapEntry& m = out->pci_intmap[out->pci_intmap_count++];
        m.child_addr[0] = Be32(e);
        m.child_addr[1] = Be32(e + 4);
        m.child_addr[2] = Be32(e + 8);
        m.pin = Be32(e + 12);
        m.intid = GicSpecToIntId(spec);
        m.edge = flags == 1u || flags == 2u;
    }
}

void CommitNode(const Node& n, const Node& parent, u32 depth, const Node* grandparent, Deferred* def, PlatformInfo* out)
{
    PhysRange r{};
    if (depth == 2 && grandparent != nullptr && StrEq(parent.name, "reserved-memory"))
    {
        for (u32 i = 0; RegTuple(n, parent, i, &r); ++i)
        {
            AddReserved(out, r.base, r.size);
        }
        return;
    }
    if (depth == 2 && StrEq(parent.name, "cpus") && n.is_cpu)
    {
        // cpu nodes: #address-cells of /cpus is 1 or 2, #size-cells 0.
        if (RegTuple(n, parent, 0, &r))
        {
            if (out->cpu_count < PlatformInfo::kMaxCpus)
            {
                out->cpu_mpidr[out->cpu_count++] = r.base;
            }
            else
            {
                out->cpu_overflow = true;
            }
            if (n.enable_method == nullptr || !StringListContains(n.enable_method, n.enable_method_len, "psci"))
            {
                out->cpus_all_psci = false;
            }
        }
        return;
    }
    if (depth == 2 && n.compat != nullptr && (IsGicV2Compat(parent) || IsGicV3Compat(parent)))
    {
        // GIC children: MSI frames. The GIC's `ranges` is empty (identity)
        // on QEMU virt, so `reg` is a CPU physical address.
        if (!out->gic_v2m_found && StringListContains(n.compat, n.compat_len, "arm,gic-v2m-frame") &&
            RegTuple(n, parent, 0, &r))
        {
            out->gic_v2m_found = true;
            out->gic_v2m_pa = r.base;
            out->gic_v2m_size = r.size;
        }
        if (!out->gic_its_found && StringListContains(n.compat, n.compat_len, "arm,gic-v3-its") &&
            RegTuple(n, parent, 0, &r))
        {
            out->gic_its_found = true;
            out->gic_its_pa = r.base;
            out->gic_its_size = r.size;
            out->gic_its_phandle = n.phandle;
        }
        return;
    }
    if (depth != 1)
    {
        return;
    }

    if (n.is_memory || StartsWith(n.name, "memory@"))
    {
        const u32 count = RegTupleCount(n, parent);
        for (u32 i = 0; i < count && out->mem_count < PlatformInfo::kMaxMem; ++i)
        {
            if (RegTuple(n, parent, i, &r) && r.size != 0)
            {
                out->mem[out->mem_count++] = r;
            }
        }
        return;
    }
    if (n.compat == nullptr)
    {
        return;
    }
    if (!out->uart_found && StringListContains(n.compat, n.compat_len, "arm,pl011"))
    {
        if (RegTuple(n, parent, 0, &r))
        {
            out->uart_pa = r.base;
            out->uart_found = true;
        }
        return;
    }
    const bool gic_v2 = IsGicV2Compat(n);
    const bool gic_v3 = IsGicV3Compat(n);
    if ((gic_v2 || gic_v3) && out->gic_version == GicVersion::kNone)
    {
        PhysRange d{};
        PhysRange c{};
        if (RegTuple(n, parent, 0, &d) && RegTuple(n, parent, 1, &c))
        {
            out->gic_version = gic_v3 ? GicVersion::kV3 : GicVersion::kV2;
            out->gicd_pa = d.base;
            out->gicd_size = d.size;
            out->gic_cpu_pa = c.base;
            out->gic_cpu_size = c.size;
            def->gic_phandle = n.phandle;
            def->gic_addr_cells = n.addr_cells_set ? n.addr_cells : 0u;
            def->gic_interrupt_cells = n.interrupt_cells;
        }
        return;
    }
    if (StringListContains(n.compat, n.compat_len, "arm,armv8-timer") ||
        StringListContains(n.compat, n.compat_len, "arm,armv7-timer"))
    {
        // Order per binding: secure phys, non-secure phys, virt, hyp.
        if (n.interrupts != nullptr && n.interrupts_len >= 36u && (n.interrupts_len % 12u) == 0u)
        {
            out->timer_phys_intid = GicSpecToIntId(n.interrupts + 12);
            out->timer_virt_intid = GicSpecToIntId(n.interrupts + 24);
            out->timer_found = true;
        }
        return;
    }
    if (StringListContains(n.compat, n.compat_len, "virtio,mmio"))
    {
        // interrupts = <type num flags>; QEMU virt: <0 (SPI) 16+i 1 (edge)>.
        if (out->virtio_count < PlatformInfo::kMaxVirtio && RegTuple(n, parent, 0, &r) && n.interrupts != nullptr &&
            n.interrupts_len >= 12u)
        {
            const u32 flags = Be32(n.interrupts + 8) & 0xFu;
            out->virtio[out->virtio_count++] =
                VirtioMmioSlot{r.base, r.size, GicSpecToIntId(n.interrupts), flags == 1u || flags == 2u};
        }
        return;
    }
    if (!out->pci_found && StringListContains(n.compat, n.compat_len, "pci-host-ecam-generic"))
    {
        PhysRange ecam{};
        if (!RegTuple(n, parent, 0, &ecam) || ecam.size < (1ULL << 20))
        {
            return;
        }
        out->pci_found = true;
        out->pci_ecam_pa = ecam.base;
        out->pci_ecam_size = ecam.size;
        def->imap = n.interrupt_map;
        def->imap_len = n.interrupt_map_len;
        def->imap_mask = n.interrupt_map_mask;
        def->imap_mask_len = n.interrupt_map_mask_len;
        def->pci_addr_cells = n.addr_cells;
        def->pci_interrupt_cells = n.interrupt_cells;
        if (n.msi_map != nullptr && n.msi_map_len >= 16u)
        {
            out->pci_msi_map_found = true;
            out->pci_msi_rid_base = Be32(n.msi_map);
            out->pci_msi_phandle = Be32(n.msi_map + 4);
            out->pci_msi_base = Be32(n.msi_map + 8);
            out->pci_msi_length = Be32(n.msi_map + 12);
        }
        out->pci_bus_start = 0;
        out->pci_bus_end = static_cast<u32>((ecam.size >> 20) - 1);
        if (n.bus_range != nullptr && n.bus_range_len == 8)
        {
            out->pci_bus_start = Be32(n.bus_range);
            out->pci_bus_end = Be32(n.bus_range + 4);
        }
        // ranges = <pci-addr (3 cells) cpu-addr (parent cells) size (own
        // size cells)>*; phys.hi bits 25:24 = space (2 = 32-bit memory).
        const u32 child = n.addr_cells;
        const u32 pac = parent.addr_cells;
        const u32 sc = n.size_cells;
        const u32 entry = (child + pac + sc) * 4u;
        if (child != 3 || n.ranges == nullptr || entry == 0)
        {
            return;
        }
        for (u32 off = 0; off + entry <= n.ranges_len; off += entry)
        {
            const u8* e = n.ranges + off;
            const u32 space = (Be32(e) >> 24) & 0x3u;
            u64 bus = 0;
            u64 cpu = 0;
            u64 size = 0;
            if (space == 2u && ReadCells(e + 4, 2, &bus) && ReadCells(e + 12, pac, &cpu) &&
                ReadCells(e + 12 + pac * 4u, sc, &size))
            {
                out->pci_mmio32_bus = bus;
                out->pci_mmio32_pa = cpu;
                out->pci_mmio32_size = size;
                break;
            }
        }
        return;
    }
    if (StartsWith(n.name, "psci") && n.method != nullptr)
    {
        out->psci_found = true;
        out->psci_use_hvc = StringListContains(n.method, n.method_len, "hvc");
    }
}

bool LoadHeader(u64 dtb_pa, const u8** out_base, u32* out_size)
{
    if (dtb_pa == 0 || (dtb_pa & 7u) != 0)
    {
        return false;
    }
    const auto* base = static_cast<const u8*>(PhysToVirt(dtb_pa));
    if (Be32(base) != kFdtMagic)
    {
        return false;
    }
    const u32 total = Be32(base + 4);
    const u32 version = Be32(base + 20);
    const u32 last_comp = Be32(base + 24);
    if (total < kHeaderSize || total > kMaxBlobSize || version < 16u || last_comp > 17u)
    {
        return false;
    }
    *out_base = base;
    *out_size = total;
    return true;
}

} // namespace

bool FdtProbe(u64 dtb_pa)
{
    const u8* base = nullptr;
    u32 size = 0;
    return LoadHeader(dtb_pa, &base, &size);
}

bool FdtParse(u64 dtb_pa, PlatformInfo* out)
{
    const u8* blob = nullptr;
    u32 total = 0;
    if (out == nullptr || !LoadHeader(dtb_pa, &blob, &total))
    {
        return false;
    }
    *out = PlatformInfo{};
    out->dtb_pa = dtb_pa;
    out->dtb_size = total;

    const u32 off_struct = Be32(blob + 8);
    const u32 off_strings = Be32(blob + 12);
    const u32 off_rsvmap = Be32(blob + 16);
    const u32 size_strings = Be32(blob + 32);
    const u32 size_struct = Be32(blob + 36);
    if (off_struct > total || size_struct > total - off_struct || off_strings > total ||
        size_strings > total - off_strings || off_rsvmap > total)
    {
        return false;
    }

    // /memreserve/ block: (address, size) u64 pairs terminated by 0,0.
    for (u32 off = off_rsvmap; off + 16u <= total; off += 16u)
    {
        const u64 base = Be64(blob + off);
        const u64 size = Be64(blob + off + 8);
        if (base == 0 && size == 0)
        {
            break;
        }
        AddReserved(out, base, size);
    }

    Node stack[kMaxDepth];
    Deferred def{};
    i32 depth = -1;
    u32 off = off_struct;
    const u32 end = off_struct + size_struct;
    bool saw_end = false;
    while (!saw_end)
    {
        if (off + 4u > end)
        {
            return false;
        }
        const u32 tok = Be32(blob + off);
        off += 4;
        switch (tok)
        {
        case kTokBeginNode:
        {
            const char* name = reinterpret_cast<const char*>(blob + off);
            u32 n = 0;
            while (off + n < end && blob[off + n] != 0)
            {
                ++n;
            }
            if (off + n >= end)
            {
                return false;
            }
            off += Align4(n + 1u);
            ++depth;
            if (depth >= static_cast<i32>(kMaxDepth))
            {
                return false;
            }
            ResetNode(&stack[depth], name);
            break;
        }
        case kTokEndNode:
        {
            if (depth < 0)
            {
                return false;
            }
            if (depth >= 1)
            {
                const Node* grandparent = (depth >= 2) ? &stack[depth - 2] : nullptr;
                CommitNode(stack[depth], stack[depth - 1], static_cast<u32>(depth), grandparent, &def, out);
            }
            --depth;
            break;
        }
        case kTokProp:
        {
            if (depth < 0 || off + 8u > end)
            {
                return false;
            }
            const u32 len = Be32(blob + off);
            const u32 nameoff = Be32(blob + off + 4);
            off += 8;
            if (len > end - off || nameoff >= size_strings)
            {
                return false;
            }
            const u8* value = blob + off;
            const char* pname = reinterpret_cast<const char*>(blob + off_strings + nameoff);
            // The property name must be NUL-terminated inside the strings block.
            u32 k = 0;
            while (nameoff + k < size_strings && pname[k] != '\0')
            {
                ++k;
            }
            if (nameoff + k >= size_strings)
            {
                return false;
            }
            Node& node = stack[depth];
            if (StrEq(pname, "#address-cells") && len == 4)
            {
                node.addr_cells = Be32(value);
                node.addr_cells_set = true;
            }
            else if (StrEq(pname, "#interrupt-cells") && len == 4)
            {
                node.interrupt_cells = Be32(value);
            }
            else if (StrEq(pname, "phandle") && len == 4)
            {
                node.phandle = Be32(value);
            }
            else if (StrEq(pname, "interrupt-map"))
            {
                node.interrupt_map = value;
                node.interrupt_map_len = len;
            }
            else if (StrEq(pname, "interrupt-map-mask"))
            {
                node.interrupt_map_mask = value;
                node.interrupt_map_mask_len = len;
            }
            else if (StrEq(pname, "msi-map"))
            {
                node.msi_map = value;
                node.msi_map_len = len;
            }
            else if (StrEq(pname, "#size-cells") && len == 4)
            {
                node.size_cells = Be32(value);
            }
            else if (StrEq(pname, "reg"))
            {
                node.reg = value;
                node.reg_len = len;
            }
            else if (StrEq(pname, "compatible"))
            {
                node.compat = value;
                node.compat_len = len;
            }
            else if (StrEq(pname, "interrupts"))
            {
                node.interrupts = value;
                node.interrupts_len = len;
            }
            else if (StrEq(pname, "method"))
            {
                node.method = value;
                node.method_len = len;
            }
            else if (StrEq(pname, "enable-method"))
            {
                node.enable_method = value;
                node.enable_method_len = len;
            }
            else if (StrEq(pname, "ranges"))
            {
                node.ranges = value;
                node.ranges_len = len;
            }
            else if (StrEq(pname, "bus-range"))
            {
                node.bus_range = value;
                node.bus_range_len = len;
            }
            else if (depth == 1 && StrEq(node.name, "chosen") && StrEq(pname, "bootargs"))
            {
                u32 i = 0;
                for (; i + 1u < sizeof(out->bootargs) && i < len && value[i] != 0; ++i)
                {
                    out->bootargs[i] = static_cast<char>(value[i]);
                }
                out->bootargs[i] = '\0';
            }
            else if (StrEq(pname, "device_type"))
            {
                node.is_memory = StringListContains(value, len, "memory");
                node.is_cpu = StringListContains(value, len, "cpu");
            }
            else if (depth == 0 && StrEq(pname, "model"))
            {
                u32 i = 0;
                for (; i + 1u < sizeof(out->model) && i < len && value[i] != 0; ++i)
                {
                    out->model[i] = static_cast<char>(value[i]);
                }
                out->model[i] = '\0';
            }
            off += Align4(len);
            break;
        }
        case kTokNop:
            break;
        case kTokEnd:
            saw_end = true;
            break;
        default:
            return false;
        }
    }
    if (depth != -1 || out->mem_count == 0)
    {
        return false;
    }
    DecodePciInterruptMap(def, out);
    return true;
}

} // namespace duetos::arch::aarch64::hw
