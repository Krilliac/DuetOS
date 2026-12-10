#!/usr/bin/env python3
# DuetOS Hypervisor (Intel VMX / AMD SVM / 4-Level EPT+NPT / VmmManager)
# fuzz seed generator.
#
# WHAT  Emits corpus seeds covering every mode (0..7) of `fuzz_vmm.cpp`:
#       - Flat x86-64 guest instruction streams on Intel VMX and AMD SVM:
#         MOV/OUT/IN port I/O, MMIO MOV read+write, SIB/disp RAM access,
#         CPUID, JMP rel8, HLT, UD2 shutdown, and EPT write-to-RX fault
#       - VM create/destroy, memory region W^X / overlap / ABA lifecycle ops
#       - Regs/Sregs canonical and CR0/CR4/EFER validation checks
#       - VMCS entry & VMX exit qualification decoding
#       - VMCB control/save validation & AMD SVM #VMEXIT decoding
#       - 4-level EPT/NPT 2 MiB map -> 4 KiB split -> translate -> unmap ops.
#
# USAGE  python3 gen_vmm_seeds.py <out_dir>

import os
import struct
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)

    # Guest 1: MOV AL, 'D'; OUT 0xE9, AL; MOV EAX, 0; CPUID; HLT
    guest_out_cpuid_hlt = bytes([
        0xB0, 0x44,              # mov al, 0x44
        0xE6, 0xE9,              # out 0xE9, al
        0xB8, 0x00, 0x00, 0x00, 0x00,  # mov eax, 0
        0x0F, 0xA2,              # cpuid
        0xF4,                    # hlt
    ])

    # Guest 2: IN/OUT via DX and imm8
    guest_in_out_dx = bytes([
        0x66, 0xBA, 0xF8, 0x03,  # mov dx, 0x03F8
        0xEC,                    # in al, dx
        0xEE,                    # out dx, al
        0xE4, 0x80,              # in al, 0x80
        0xE6, 0x80,              # out 0x80, al
        0xF4,                    # hlt
    ])

    # Guest 3: MMIO write + MMIO read via [RDI] (RDI pre-seeded to 0xFEC00000)
    guest_mmio_mov = bytes([
        0xB8, 0x78, 0x56, 0x34, 0x12,  # mov eax, 0x12345678
        0x89, 0x07,                    # mov [rdi], eax       -> MmioWrite
        0x8B, 0x1F,                    # mov ebx, [rdi]       -> MmioRead
        0xC7, 0x07, 0xEF, 0xBE, 0xAD, 0xDE,  # mov dword [rdi], 0xDEADBEEF -> MmioWrite
        0xF4,                          # hlt
    ])

    # Guest 4: RAM SIB addressing + JMP rel8 + NOP + HLT (RBX pre-seeded to 0x4000)
    guest_ram_sib_jmp = bytes([
        0xB9, 0x01, 0x00, 0x00, 0x00,  # mov ecx, 1
        0xC7, 0x44, 0x8B, 0x08, 0xBE, 0xBA, 0xFE, 0xCA,  # mov dword [rbx+rcx*4+8], 0xCAFEBABE
        0x8B, 0x44, 0x8B, 0x08,        # mov eax, [rbx+rcx*4+8]
        0xEB, 0x01,                    # jmp +1
        0x90,                          # nop (skipped)
        0x90,                          # nop
        0xF4,                          # hlt
    ])

    # Guest 5: EPT write fault into RX code page [0x1000]
    guest_ept_write_fault = bytes([
        0xBB, 0x00, 0x10, 0x00, 0x00,  # mov ebx, 0x1000 (RX code page)
        0x89, 0x03,                    # mov [rbx], eax -> EptViolation (write on RX)
        0x0F, 0x0B,                    # ud2
    ])

    # Guest 6: UD2 triple-fault / shutdown
    guest_ud2_shutdown = bytes([0x90, 0x0F, 0x0B])

    # Mode 2: VM lifecycle + memory region operations (12 bytes per op)
    mem_ops = (
        struct.pack("<BBBBII", 0, 0, 0, 0, 0, 0)              # CreateVm(IntelVmx)
        + struct.pack("<BBBBII", 1, 0, 0, 0, 0, 0)            # CreateVcpu
        + struct.pack("<BBBBII", 2, 0, 0, 0x05, 0x2204, 0x1)  # SetUserMemoryRegion RX 2 pages @ 0x1000
        + struct.pack("<BBBBII", 2, 0, 1, 0x07, 0x1204, 0x4)  # W^X violation RWX -> rejected
        + struct.pack("<BBBBII", 2, 0, 1, 0x03, 0x1204, 0x1)  # Overlap with slot 0 -> rejected
        + struct.pack("<BBBBII", 2, 0, 1, 0x03, 0x1204, 0x4)  # Valid RW @ 0x4000
        + struct.pack("<BBBBII", 3, 0, 0, 0, 32, 0x4)         # LoadFlatGuestBinary + ReadGuestMemory
        + struct.pack("<BBBBII", 4, 0, 0, 0x05, 0, 0x1000)    # TranslateGuestAddress
        + struct.pack("<BBBBII", 5, 0, 0, 0, 0, 0)            # DestroyVm
        + struct.pack("<BBBBII", 6, 0, 0, 0, 0, 0)            # Stale ABA handle probe
    )

    # Mode 3: Regs & Sregs validation (84 bytes)
    regs_sregs = struct.pack(
        "<QQQQQQQQQQI",
        0xFFFFFFFF80100000,  # rip (canonical)
        0xFFFFFFFF80200000,  # rsp (canonical)
        0x0000000000000002,  # rflags (fixed bit 1)
        0x12345678,          # rax
        0x80000021,          # cr0 (PE|NE|PG)
        0x00100000,          # cr3
        0x00002020,          # cr4 (PAE|VMXE)
        0x0000000000001D00,  # efer (LME|LMA|NXE|SVME)
        0xFFFFFFFF80300000,  # gdtr.base
        0xFFFFFFFF80301000,  # idtr.base
        (1 << 13),           # cs.access_rights (L=1, D=0)
    )

    # Mode 4: VMX controls + VMX exit decode + VMCS shadow state (120 bytes)
    cap_msr = (0xFFF9FFFE << 32) | 0x0401E172
    ept_ptr = 0x00200000 | 6 | (3 << 3) | (1 << 6)
    vmcs_seed = (
        struct.pack("<IIQ", (1 << 7) | (1 << 31), (1 << 24), cap_msr)  # AdjustVmxControls (16B)
        + struct.pack("<IQQI", 48, 0x182, 0xFEC00000, 3)               # DecodeVmxExit EPT violation (24B)
        + struct.pack(
            "<IIIHIQQQQQQQI",
            (1 << 31) | (1 << 7),   # cpu_based_ctls
            (1 << 1) | (1 << 5),    # secondary (EPT|VPID)
            (1 << 9) | (1 << 15),   # vm_entry (IA32e|LoadEfer)
            1,                      # vpid
            (1 << 13),              # cs_access_rights
            ept_ptr,                # ept_pointer
            0x80000021,             # cr0
            0x00100000,             # cr3
            0x00002020,             # cr4
            0x00000D00,             # efer
            0xFFFFFFFF80100000,     # rip
            0xFFFFFFFF80200000,     # rsp
            0x00000002,             # rflags
        )
    )

    # Mode 5: AMD SVM #VMEXIT decode + VMCB validation (115 bytes)
    vmcb_seed = (
        struct.pack("<QQQ", 0x400, (1 << 0) | (1 << 1) | (1 << 32), 0xFEC00000)  # NPF exit (24B)
        + struct.pack(
            "<IIIQQQQQQQQQIHB",
            (1 << 18) | (1 << 24),  # intercept_misc1
            (1 << 0),               # intercept_misc2 (VMRUN mandatory)
            1,                      # guest_asid
            0x00800000,             # iopm_base_pa
            0x00804000,             # msrpm_base_pa
            1,                      # np_enable
            0x00200000,             # n_cr3
            0x1D00,                 # efer (SVME|NXE|LMA|LME)
            0x80000021,             # cr0
            0x00100000,             # cr3
            0x00000020,             # cr4
            0x00001000,             # rip
            0x00004F00,             # rsp (u32)
            64,                     # max_asid (u16)
            16,                     # phys_bits selector (u8)
        )
    )

    # Mode 6: EPT/NPT 2M map -> 4K split -> translate -> query A/D -> unmap
    ept_script = bytes([0x06, 0x00]) + (
        struct.pack("<BBBBII", 1, 0x03, 4, 0x02, 1, 1)    # MapPage2M RW at 2M
        + struct.pack("<BBBBII", 0, 0x05, 4, 0x05, 0, 2)  # MapPage4K RX at 0
        + struct.pack("<BBBBII", 4, 0x01, 4, 0x02, 1, 0)  # TranslateGpa read on 2M page
        + struct.pack("<BBBBII", 5, 0x01, 4, 0x02, 1, 0)  # QueryLeafAdBits
        + struct.pack("<BBBBII", 2, 0x00, 4, 0x02, 1, 0)  # UnmapPage4K (triggers 2M split!)
        + struct.pack("<BBBBII", 6, 0x00, 4, 0x04, 0, 4)  # MakeEptPointer / MakeNptCr3
        + struct.pack("<BBBBII", 3, 0x00, 4, 0x02, 1, 0)  # UnmapPage2M
    )

    seeds = {
        "00_vmx_out_cpuid_hlt.bin": bytes([0]) + guest_out_cpuid_hlt,
        "01_vmx_in_out_dx.bin": bytes([0]) + guest_in_out_dx,
        "02_vmx_mmio_mov.bin": bytes([0]) + guest_mmio_mov,
        "03_vmx_ram_sib_jmp.bin": bytes([0]) + guest_ram_sib_jmp,
        "04_vmx_ept_write_fault.bin": bytes([0]) + guest_ept_write_fault,
        "05_vmx_ud2_shutdown.bin": bytes([0]) + guest_ud2_shutdown,
        "06_svm_mmio_and_io.bin": bytes([1]) + guest_mmio_mov,
        "07_svm_out_cpuid_hlt.bin": bytes([1]) + guest_out_cpuid_hlt,
        "08_mem_regions_lifecycle.bin": bytes([2]) + mem_ops,
        "09_regs_sregs_checks.bin": bytes([3]) + regs_sregs,
        "10_vmcs_entry_and_exit.bin": bytes([4]) + vmcs_seed,
        "11_vmcb_validate_and_exit.bin": bytes([5]) + vmcb_seed,
        "12_ept_npt_2m_split.bin": bytes([6]) + ept_script,
        "13_dual_backend_sweep.bin": bytes([7]) + guest_out_cpuid_hlt,
    }

    for name, payload in seeds.items():
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(payload)

    print(f"gen_vmm_seeds: wrote {len(seeds)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
