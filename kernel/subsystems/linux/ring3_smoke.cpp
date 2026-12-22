/*
 * DuetOS — Linux-subsystem ring-3 smoke probes: implementation.
 *
 * Companion to ring3_smoke.h (Linux subsystem) — see there fo
 * the per-probe contract.
 *
 * WHAT
 *   The Linux-flavour analogue of kernel/proc/ring3_smoke.cpp:
 *   spawns ring-3 tasks built from hand-laid bytecode that
 *   exercise the Linux ABI surface specifically (the `syscall`
 *   instruction path, MSR_LSTAR routing, Linux-specific syscall
 *   numbers, errno return-value convention).
 *
 * HOW
 *   Same WriteUserCodeFrame pattern as proc/ring3_smoke.cpp:
 *   bytecode laid into a fresh frame, mapped user-RX, task
 *   spawned with abi_flavor = kAbiLinux so the syscall MSR is
 *   activated for that task. Each Spawn*Probe targets one
 *   Linux syscall and asserts the expected return.
 */

#include "subsystems/linux/ring3_smoke.h"

#include "arch/x86_64/gdt.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/usermode.h"
#include "log/klog.h"
#include "core/panic.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "generated_synet_elf.h"
#include "generated_synfs_elf.h"
#include "generated_synfull_elf.h"
#include "generated_synproc_elf.h"
#include "generated_synxtest_elf.h"
#include "cpu/percpu.h"
#include "fs/ramfs.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sched/sched.h"

namespace duetos::subsystems::linux
{

namespace
{

using duetos::core::CurrentProcess;
using duetos::core::kAbiLinux;
using duetos::core::Process;
using duetos::core::ProcessCreate;
using duetos::mm::AddressSpace;
using duetos::mm::AddressSpaceCreate;
using duetos::mm::AddressSpaceMapUserPage;
using duetos::mm::AllocateFrame;
using duetos::mm::PhysAddr;

// Raw machine code for the smoke task. Tests the full Linux-ABI
// I/O + memory path in one ring-3 task:
//
//   1. mmap(NULL, 4096, RW, MAP_PRIVATE|MAP_ANON, -1, 0)
//      -> rax = new VA. Stored in r12.
//   2. Write "MOK\n" into the fresh page via r12-relative stores.
//      If mmap didn't actually map the page, these writes #PF and
//      the task-kill log appears — a visible failure signal.
//   3. write(1, r12, 4)  -> prints "MOK\n" to COM1.
//   4. write(1, msg, 13) -> prints "hello linux!\n".
//   5. exit_group(0x42)
//   6. ud2 (unreachable guard)
//
// Everything is position-independent:
//   - mmap/write/exit_group arguments are pure immediates.
//   - The "hello linux!\n" buffer is addressed via RIP-relative LEA.
//
// R12 addressing requires SIB bytes (r12's encoding collides with
// "SIB follows" in the ModRM rm field), which is why the stores
// into *r12 are 5-6 bytes each instead of 3-4.
constexpr u8 kPayload[] = {
    // mmap(NULL, 4096, 3, 0x22, -1, 0)
    0xB8,
    0x09,
    0x00,
    0x00,
    0x00, // mov eax, 9         ; sys_mmap
    0x31,
    0xFF, // xor edi, edi       ; addr=NULL
    0xBE,
    0x00,
    0x10,
    0x00,
    0x00, // mov esi, 0x1000    ; len=4096
    0xBA,
    0x03,
    0x00,
    0x00,
    0x00, // mov edx, 3         ; prot=RW
    0x41,
    0xBA,
    0x22,
    0x00,
    0x00,
    0x00, // mov r10d, 0x22     ; flags=PRIVATE|ANON
    0x41,
    0xB8,
    0xFF,
    0xFF,
    0xFF,
    0xFF, // mov r8d, -1        ; fd=-1
    0x45,
    0x31,
    0xC9, // xor r9d, r9d       ; offset=0
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC4, // mov r12, rax       ; save mmap'd VA
    // Write "MOK\n" to the mapped page. If mmap failed silently
    // (returned an errno-encoded value), these writes will #PF.
    0x41,
    0xC6,
    0x04,
    0x24,
    0x4D, // mov byte [r12],    'M'
    0x41,
    0xC6,
    0x44,
    0x24,
    0x01,
    0x4F, // mov byte [r12+1],  'O'
    0x41,
    0xC6,
    0x44,
    0x24,
    0x02,
    0x4B, // mov byte [r12+2],  'K'
    0x41,
    0xC6,
    0x44,
    0x24,
    0x03,
    0x0A, // mov byte [r12+3],  '\n'
    // write(1, r12, 4)
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1
    0xBF,
    0x01,
    0x00,
    0x00,
    0x00, // mov edi, 1
    0x4C,
    0x89,
    0xE6, // mov rsi, r12
    0xBA,
    0x04,
    0x00,
    0x00,
    0x00, // mov edx, 4
    0x0F,
    0x05, // syscall
    // write(1, msg, 13) — "hello linux!\n"
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1
    0xBF,
    0x01,
    0x00,
    0x00,
    0x00, // mov edi, 1
    0x48,
    0x8D,
    0x35,
    0x15,
    0x00,
    0x00,
    0x00, // lea rsi, [rip+0x15]
    0xBA,
    0x0D,
    0x00,
    0x00,
    0x00, // mov edx, 13
    0x0F,
    0x05, // syscall
    // exit_group(0x42)
    0xB8,
    0xE7,
    0x00,
    0x00,
    0x00, // mov eax, 231
    0xBF,
    0x42,
    0x00,
    0x00,
    0x00, // mov edi, 0x42
    0x0F,
    0x05, // syscall
    0x0F,
    0x0B, // ud2
    // msg — LEA's disp32 (0x15 = 21) resolves relative to the
    // instruction FOLLOWING the lea. Keep this comment honest
    // if you edit the payload above — the displacement needs
    // to equal (offset_of_msg - offset_after_lea).
    'h',
    'e',
    'l',
    'l',
    'o',
    ' ',
    'l',
    'i',
    'n',
    'u',
    'x',
    '!',
    '\n',
};

// Hard-coded VAs — simpler than ASLR for a smoke. Chosen to avoid
// collision with the native smoke's randomised range. Ring-3
// user-only code+stack pair sits at 0x68_xxxxxxxx, well within
// the user half.
constexpr u64 kCodeVa = 0x0000'6800'0000'0000ull;
constexpr u64 kStackVa = kCodeVa + 0x10000;

// Linux-ABI heap + mmap anchors. Brk heap sits just past the
// code+stack, mmap region above that. Must not collide with
// kCodeVa / kStackVa. The ELF loader (future) will set these
// from the loaded image's end-of-data + TASK_SIZE analogues.
constexpr u64 kBrkBase = kCodeVa + 0x100'0000ull; // 16 MiB past code
constexpr u64 kMmapBase = 0x0000'7000'0000'0000ull;

} // namespace

namespace
{

// ELF64 field layout: ehdr (64 B) then one phdr (56 B) then the
// payload. We cheat on alignment by choosing p_vaddr = 0x400078
// so the segment's (vaddr % kPageSize) matches p_offset (120) —
// the ElfLoader validates this equivalence. Keeps the ELF tiny
// (one 4 KiB page instead of padding to a real 4 KiB offset).
constexpr u64 kSmokeElfVaddr = 0x0000'0000'0040'0078ull;
constexpr u64 kSmokeElfPhdrSize = 56;
constexpr u64 kSmokeElfEhdrSize = 64;

// Build a valid ELF64 image into `out_buf` with the Linux smoke
// payload inline. Returns total bytes written. Caller sizes the
// buffer at kSmokeElfEhdrSize + kSmokeElfPhdrSize + sizeof(kPayload)
// (= 64 + 56 + payload = ~260 bytes for our current payload).
u64 BuildLinuxElf(u8* out_buf, u64 buf_cap)
{
    const u64 total = kSmokeElfEhdrSize + kSmokeElfPhdrSize + sizeof(kPayload);
    if (buf_cap < total)
    {
        return 0;
    }
    // Zero everything first so reserved fields / e_flags read as 0.
    for (u64 i = 0; i < total; ++i)
        out_buf[i] = 0;

    auto put_u16 = [&](u64 off, u16 v)
    {
        out_buf[off + 0] = static_cast<u8>(v);
        out_buf[off + 1] = static_cast<u8>(v >> 8);
    };
    auto put_u32 = [&](u64 off, u32 v)
    {
        out_buf[off + 0] = static_cast<u8>(v);
        out_buf[off + 1] = static_cast<u8>(v >> 8);
        out_buf[off + 2] = static_cast<u8>(v >> 16);
        out_buf[off + 3] = static_cast<u8>(v >> 24);
    };
    auto put_u64 = [&](u64 off, u64 v)
    {
        for (u64 i = 0; i < 8; ++i)
            out_buf[off + i] = static_cast<u8>(v >> (i * 8));
    };

    // --- ehdr ---
    out_buf[0] = 0x7F;
    out_buf[1] = 'E';
    out_buf[2] = 'L';
    out_buf[3] = 'F';
    out_buf[4] = 2; // EI_CLASS = ELFCLASS64
    out_buf[5] = 1; // EI_DATA = ELFDATA2LSB
    out_buf[6] = 1; // EI_VERSION = EV_CURRENT
    out_buf[7] = 0; // EI_OSABI = ELFOSABI_SYSV — our loader doesn't check
    // bytes 8..15 already zeroed.
    put_u16(16, 2);                 // e_type = ET_EXEC
    put_u16(18, 0x3E);              // e_machine = EM_X86_64
    put_u32(20, 1);                 // e_version = EV_CURRENT
    put_u64(24, kSmokeElfVaddr);    // e_entry — points at payload byte 0
    put_u64(32, kSmokeElfEhdrSize); // e_phoff = 64
    put_u64(40, 0);                 // e_shoff = 0, no sections
    put_u32(48, 0);                 // e_flags
    put_u16(52, static_cast<u16>(kSmokeElfEhdrSize));
    put_u16(54, static_cast<u16>(kSmokeElfPhdrSize));
    put_u16(56, 1); // e_phnum = 1
    put_u16(58, 0); // e_shentsize
    put_u16(60, 0); // e_shnum
    put_u16(62, 0); // e_shstrndx

    // --- phdr[0] at offset 64 ---
    const u64 phdr = kSmokeElfEhdrSize;
    const u64 p_offset = kSmokeElfEhdrSize + kSmokeElfPhdrSize; // = 120
    put_u32(phdr + 0, 1);                                       // p_type = PT_LOAD
    put_u32(phdr + 4, 0x05);                                    // p_flags = PF_R | PF_X — RX code
    put_u64(phdr + 8, p_offset);
    put_u64(phdr + 16, kSmokeElfVaddr);
    put_u64(phdr + 24, kSmokeElfVaddr);
    put_u64(phdr + 32, sizeof(kPayload)); // p_filesz
    put_u64(phdr + 40, sizeof(kPayload)); // p_memsz
    put_u64(phdr + 48, 0x1000);           // p_align
    // 120 % 0x1000 == 120 and 0x400078 % 0x1000 == 120, so the
    // ElfLoader's "p_offset % p_align == p_vaddr % p_align" check
    // passes.

    // --- payload at offset 120 ---
    for (u64 i = 0; i < sizeof(kPayload); ++i)
        out_buf[p_offset + i] = kPayload[i];

    return total;
}

} // namespace

// File-I/O smoke payload: open("HELLO.TXT", O_RDONLY, 0) ->
// mmap a 4 KiB buf -> read(fd, buf, 32) -> write(1, buf, n) ->
// close(fd) -> write(1, "done\n", 5) -> exit_group(0x42). Expected
// stdout on boot: "hello from fat32\ndone\n".
//
// Byte layout:
//   0..144  : instructions
//   145..154: "HELLO.TXT\0"   (path, 10 bytes)
//   155..159: "done\n"         (ok marker, 5 bytes)
//
// Both LEA displacements (0x85 and 0x1F) are RIP-relative so this
// is position-independent — loader can place it at any VA.
constexpr u8 kFilePayload[] = {
    // open("HELLO.TXT", 0, 0)
    0xB8,
    0x02,
    0x00,
    0x00,
    0x00, // mov eax, 2
    0x48,
    0x8D,
    0x3D,
    0x85,
    0x00,
    0x00,
    0x00, // lea rdi, [rip+0x85] (path)
    0x31,
    0xF6, // xor esi, esi   (flags=0)
    0x31,
    0xD2, // xor edx, edx   (mode=0)
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC5, // mov r13, rax   (save fd)
    // mmap(NULL, 4096, 3, 0x22, -1, 0)
    0xB8,
    0x09,
    0x00,
    0x00,
    0x00, // mov eax, 9
    0x31,
    0xFF, // xor edi, edi
    0xBE,
    0x00,
    0x10,
    0x00,
    0x00, // mov esi, 0x1000
    0xBA,
    0x03,
    0x00,
    0x00,
    0x00, // mov edx, 3
    0x41,
    0xBA,
    0x22,
    0x00,
    0x00,
    0x00, // mov r10d, 0x22
    0x41,
    0xB8,
    0xFF,
    0xFF,
    0xFF,
    0xFF, // mov r8d, -1
    0x45,
    0x31,
    0xC9, // xor r9d, r9d
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC4, // mov r12, rax (buf)
    // read(fd, buf, 32)
    0xB8,
    0x00,
    0x00,
    0x00,
    0x00, // mov eax, 0  (sys_read)
    0x44,
    0x89,
    0xEF, // mov edi, r13d (fd)
    0x4C,
    0x89,
    0xE6, // mov rsi, r12
    0xBA,
    0x20,
    0x00,
    0x00,
    0x00, // mov edx, 32
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC6, // mov r14, rax (n bytes)
    // write(1, buf, r14)
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1
    0xBF,
    0x01,
    0x00,
    0x00,
    0x00, // mov edi, 1
    0x4C,
    0x89,
    0xE6, // mov rsi, r12
    0x4C,
    0x89,
    0xF2, // mov rdx, r14
    0x0F,
    0x05, // syscall
    // close(fd)
    0xB8,
    0x03,
    0x00,
    0x00,
    0x00, // mov eax, 3  (sys_close)
    0x44,
    0x89,
    0xEF, // mov edi, r13d
    0x0F,
    0x05, // syscall
    // write(1, "done\n", 5)
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1
    0xBF,
    0x01,
    0x00,
    0x00,
    0x00, // mov edi, 1
    0x48,
    0x8D,
    0x35,
    0x1F,
    0x00,
    0x00,
    0x00, // lea rsi, [rip+0x1F] (done)
    0xBA,
    0x05,
    0x00,
    0x00,
    0x00, // mov edx, 5
    0x0F,
    0x05, // syscall
    // exit_group(0x42)
    0xB8,
    0xE7,
    0x00,
    0x00,
    0x00, // mov eax, 231
    0xBF,
    0x42,
    0x00,
    0x00,
    0x00, // mov edi, 0x42
    0x0F,
    0x05, // syscall
    0x0F,
    0x0B, // ud2
    // path: "HELLO.TXT\0"
    'H',
    'E',
    'L',
    'L',
    'O',
    '.',
    'T',
    'X',
    'T',
    0,
    // done: "done\n"
    'd',
    'o',
    'n',
    'e',
    '\n',
};

void SpawnRing3LinuxFileSmoke()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnRing3LinuxFileSmoke");

    auto as_r = AddressSpaceCreate(/*frame_budget=*/16);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "AddressSpaceCreate failed");
        return;
    }
    const PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        core::DebugPanicOrWarn("linux/smoke", "frame alloc failed");
        return;
    }
    auto* code_direct = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        code_direct[i] = 0;
    for (u64 i = 0; i < sizeof(kFilePayload); ++i)
        code_direct[i] = kFilePayload[i];

    // Different VA pair so this task doesn't collide with the
    // existing hand-crafted Linux smoke.
    const u64 code_va = 0x0000'6900'0000'0000ull;
    const u64 stack_va = code_va + 0x10000;
    AddressSpaceMapUserPage(as, code_va, code_frame, mm::kPagePresent | mm::kPageUser);
    AddressSpaceMapUserPage(as, stack_va, stack_frame,
                            mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);

    core::CapSet file_caps = core::CapSetEmpty();
    core::CapSetAdd(file_caps, core::kCapFsRead);
    // Its stdout IS the smoke output: Linux fd 1/2 writes reach COM1 only
    // with kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSetAdd(file_caps, core::kCapSerialConsole);
    Process* proc = ProcessCreate("linux-file-smoke", as, file_caps, fs::RamfsTrustedRoot(), code_va, stack_va,
                                  core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "ProcessCreate failed");
        return;
    }
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = code_va + 0x100'0000ull;
    proc->linux_brk_current = proc->linux_brk_base;
    proc->linux_mmap_cursor = 0x0000'7100'0000'0000ull;

    arch::SerialWrite("[linux] queued ring3 file smoke: open+read+write+close\n");
    sched::SchedCreateUser(&core::Ring3UserEntry, nullptr, "linux-file-smoke", proc);
}

// File-backed mmap smoke. Hand-rolled x86_64 payload:
//
//   fd  = open("HELLO.TXT", O_RDONLY=0, mode=0)        ; nr=2
//   ptr = mmap(NULL, 17, PROT_READ=1, MAP_PRIVATE=2,
//              fd, off=0)                              ; nr=9
//   write(1, ptr, 17)                                  ; nr=1
//   close(fd)                                          ; nr=3
//   exit_group(0x44)                                   ; nr=231
//   ud2                                                ; trap if reached
//
// ABI: rdi rsi rdx r10 r8 r9 (R10 not RCX — `syscall` clobbers
// rcx/r11). r12 holds the mmap'd ptr across the write call,
// r13 holds the fd across mmap+write+close.
//
// HELLO.TXT lives in the FAT32 sandbox volume and contains the
// 17-byte ASCII string "hello from fat32\n" (verified by
// fs/fat32 self-test). If the mmap path works the operato
// sees that exact line on the serial console; the kernel-side
// `[linux] mmap file fd=…` line confirms the kernel went down
// the new file-backed branch instead of the anonymous one.
constexpr u8 kMmapFilePayload[] = {
    // open("HELLO.TXT", 0, 0)
    0xB8,
    0x02,
    0x00,
    0x00,
    0x00, // mov eax, 2     (sys_open)
    0x48,
    0x8D,
    0x3D,
    0x57,
    0x00,
    0x00,
    0x00, // lea rdi, [rip+0x57]  (path; resolved below)
    0x31,
    0xF6, // xor esi, esi   (O_RDONLY)
    0x31,
    0xD2, // xor edx, edx   (mode=0)
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC5, // mov r13, rax   (save fd)

    // mmap(NULL, 17, PROT_READ=1, MAP_PRIVATE=2, fd=r13, 0)
    0xB8,
    0x09,
    0x00,
    0x00,
    0x00, // mov eax, 9     (sys_mmap)
    0x31,
    0xFF, // xor edi, edi
    0xBE,
    0x11,
    0x00,
    0x00,
    0x00, // mov esi, 17    (len)
    0xBA,
    0x01,
    0x00,
    0x00,
    0x00, // mov edx, 1     (PROT_READ)
    0x41,
    0xBA,
    0x02,
    0x00,
    0x00,
    0x00, // mov r10d, 2  (MAP_PRIVATE)
    0x4D,
    0x89,
    0xE8, // mov r8, r13    (fd)
    0x45,
    0x31,
    0xC9, // xor r9d, r9d   (offset=0)
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC4, // mov r12, rax   (save ptr)

    // write(1, ptr, 17)
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1     (sys_write)
    0xBF,
    0x01,
    0x00,
    0x00,
    0x00, // mov edi, 1     (stdout)
    0x4C,
    0x89,
    0xE6, // mov rsi, r12
    0xBA,
    0x11,
    0x00,
    0x00,
    0x00, // mov edx, 17
    0x0F,
    0x05, // syscall

    // close(fd)
    0xB8,
    0x03,
    0x00,
    0x00,
    0x00, // mov eax, 3     (sys_close)
    0x4C,
    0x89,
    0xEF, // mov rdi, r13
    0x0F,
    0x05, // syscall

    // exit_group(0x44)
    0xB8,
    0xE7,
    0x00,
    0x00,
    0x00, // mov eax, 231   (sys_exit_group)
    0xBF,
    0x44,
    0x00,
    0x00,
    0x00, // mov edi, 0x44  (distinct rc — not 0x42 nor 0x43)
    0x0F,
    0x05, // syscall

    0x0F,
    0x0B, // ud2 — fail loud if execution falls through

    // 0x63: "HELLO.TXT\0" — path string. The lea above uses
    // disp32=0x57 which is (this offset 0x63) - (rip after lea =
    // offset 0x0C) = 0x57. If you change the code above, fix
    // both the lea displacement AND the static_assert below.
    'H',
    'E',
    'L',
    'L',
    'O',
    '.',
    'T',
    'X',
    'T',
    0,
};
static_assert(sizeof(kMmapFilePayload) == 0x63 + 10, "kMmapFilePayload layout drifted — fix lea disp32");

void SpawnRing3LinuxMmapSmoke()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnRing3LinuxMmapSmoke");

    auto as_r = AddressSpaceCreate(/*frame_budget=*/16);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "AddressSpaceCreate failed");
        return;
    }
    const PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        core::DebugPanicOrWarn("linux/smoke", "frame alloc failed");
        return;
    }
    auto* code_direct = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        code_direct[i] = 0;
    for (u64 i = 0; i < sizeof(kMmapFilePayload); ++i)
        code_direct[i] = kMmapFilePayload[i];

    // Distinct VA so this task doesn't collide with the file-
    // smoke (0x6900...) or the original linux smoke.
    const u64 code_va = 0x0000'6A00'0000'0000ull;
    const u64 stack_va = code_va + 0x10000;
    AddressSpaceMapUserPage(as, code_va, code_frame, mm::kPagePresent | mm::kPageUser);
    AddressSpaceMapUserPage(as, stack_va, stack_frame,
                            mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);

    core::CapSet mmap_caps = core::CapSetEmpty();
    core::CapSetAdd(mmap_caps, core::kCapFsRead);
    // Its stdout IS the smoke output: Linux fd 1/2 writes reach COM1 only
    // with kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSetAdd(mmap_caps, core::kCapSerialConsole);
    Process* proc = ProcessCreate("linux-mmap-smoke", as, mmap_caps, fs::RamfsTrustedRoot(), code_va, stack_va,
                                  core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "ProcessCreate failed");
        return;
    }
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = code_va + 0x100'0000ull;
    proc->linux_brk_current = proc->linux_brk_base;
    // mmap cursor must not collide with the code/stack VAs — we
    // already use 0x6A00... for code, so park the cursor far past.
    proc->linux_mmap_cursor = 0x0000'7200'0000'0000ull;

    arch::SerialWrite("[linux] queued ring3 mmap smoke: open+mmap+write+close (expect "
                      "\"hello from fat32\" then exit 0x44)\n");
    sched::SchedCreateUser(&core::Ring3UserEntry, nullptr, "linux-mmap-smoke", proc);
}

void SpawnRing3LinuxElfSmoke()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnRing3LinuxElfSmoke");

    // Construct the ELF in a static scratch buffer. One call at a
    // time (boot-sequence-only); SpawnElfLinux copies the bytes it
    // needs into user pages, so the buffer can be reused after.
    static u8 scratch[512];
    const u64 n = BuildLinuxElf(scratch, sizeof(scratch));
    if (n == 0)
    {
        core::DebugPanicOrWarn("linux/smoke", "BuildLinuxElf scratch too small");
        return;
    }
    // Its stdout IS the smoke output: Linux fd 1/2 writes reach COM1 only
    // with kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSet elf_caps = core::CapSetEmpty();
    core::CapSetAdd(elf_caps, core::kCapSerialConsole);
    const u64 pid = core::SpawnElfLinux("linux-elf-smoke", scratch, n, elf_caps, fs::RamfsSandboxRoot(),
                                        /*frame_budget=*/16, core::kTickBudgetSandbox);
    if (pid == 0)
    {
        arch::SerialWrite("[linux] SpawnElfLinux FAILED for linux-elf-smoke\n");
    }
}

void SpawnSynxTestElf()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnSynxTestElf");

    // A real host-compiled static Linux ELF (no libc, just inline
    // syscall asm). Source: userland/apps/synxtest/synxtest.c.
    // Exercises ~12 Linux syscalls and prints a `[exe] <name> ok`
    // / `FAIL` line per syscall so the boot log shows exactly
    // which parts of the Linux ABI surface work end-to-end when
    // invoked by a non-hand-rolled binary.
    //
    // Frame budget is generous — a static gcc ELF can have 3+
    // PT_LOAD segments (note + text + rodata + eh_frame) each
    // on its own 4 KiB alignment, so it needs more user frames
    // than the hand-rolled smokes.
    // Deliberately no kCapFsRead: synxtest asserts the open() denial
    // ("[exe] open denied (sandbox: no FsRead cap) ok"). kCapSerialConsole
    // only lets its [exe] report lines reach COM1.
    core::CapSet synx_caps = core::CapSetEmpty();
    core::CapSetAdd(synx_caps, core::kCapSerialConsole);
    const u64 pid =
        core::SpawnElfLinux("synxtest", fs::generated::kBinSynxtestElfBytes, fs::generated::kBinSynxtestElfBytes_len,
                            synx_caps, fs::RamfsSandboxRoot(), /*frame_budget=*/32, core::kTickBudgetSandbox);
    if (pid == 0)
    {
        arch::SerialWrite("[linux] SpawnElfLinux FAILED for synxtest — see [elf-loader] / [pe] lines above\n");
    }
    else
    {
        arch::SerialWrite("[linux] queued synxtest: compiled-C Linux-ABI exerciser, expect [exe] lines\n");
    }
}

void SpawnSynfsElf()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnSynfsElf");

    // FS-mutation Linux-ABI exerciser. Same pattern as synxtest but
    // with kCapFsRead + kCapFsWrite so mkdir/rmdir/rename/chmod/etc.
    // actually reach the kernel handler (synxtest is caps=<none>).
    // Boot log surfaces `[fs] <name> rc=<rc>` per call.
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapFsRead);
    core::CapSetAdd(caps, core::kCapFsWrite);
    // check_file_locks forks to verify cross-process F_SETLK + shared flock.
    core::CapSetAdd(caps, core::kCapSpawnThread);
    // Its stdout IS the smoke output: Linux fd 1/2 writes reach COM1 only
    // with kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSetAdd(caps, core::kCapSerialConsole);
    const u64 pid = core::SpawnElfLinux("synfs", fs::generated::kBinSynfsElfBytes, fs::generated::kBinSynfsElfBytes_len,
                                        caps, fs::RamfsTrustedRoot(), /*frame_budget=*/32, core::kTickBudgetSandbox);
    if (pid == 0)
    {
        arch::SerialWrite("[linux] SpawnElfLinux FAILED for synfs\n");
    }
    else
    {
        arch::SerialWrite("[linux] queued synfs: FS-mutation exerciser, expect [fs] lines\n");
    }
}

void SpawnSynetElf()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnSynetElf");

    // Socket-family Linux-ABI exerciser. kCapNet so socket / bind /
    // listen / accept / connect / sendto / recvfrom / setsockopt /
    // getsockopt etc. actually reach the kernel handler. Boot log
    // surfaces `[net] <name> rc=<rc>` per call.
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapNet);
    // Its stdout IS the smoke output: Linux fd 1/2 writes reach COM1 only
    // with kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSetAdd(caps, core::kCapSerialConsole);
    const u64 pid = core::SpawnElfLinux("synet", fs::generated::kBinSynetElfBytes, fs::generated::kBinSynetElfBytes_len,
                                        caps, fs::RamfsSandboxRoot(), /*frame_budget=*/32, core::kTickBudgetSandbox);
    if (pid == 0)
    {
        arch::SerialWrite("[linux] SpawnElfLinux FAILED for synet\n");
    }
    else
    {
        arch::SerialWrite("[linux] queued synet: socket-family exerciser, expect [net] lines\n");
    }
}

void SpawnSynfullElf()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnSynfullElf");

    // Exhaustive Linux-ABI coverage exerciser. Issues every spec
    // syscall in 0..462 (modulo a small skip-list of process-
    // destructive ones) with zero args, prints `[full] <nr>=<rc>`
    // per call. Spawned with every cap we know about so cap-gated
    // syscalls actually reach their handler.
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapFsRead);
    core::CapSetAdd(caps, core::kCapFsWrite);
    core::CapSetAdd(caps, core::kCapNet);
    core::CapSetAdd(caps, core::kCapSpawnThread);
    // L11 behavioural probes (cgroup cpu/mem/io + SCHED_FIFO/RR) require
    // kCapServiceControl + kCapSchedPriority without granting kCapDebug.
    core::CapSetAdd(caps, core::kCapServiceControl);
    core::CapSetAdd(caps, core::kCapSchedPriority);
    // Its stdout IS the smoke output: Linux fd 1/2 writes reach COM1 only
    // with kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSetAdd(caps, core::kCapSerialConsole);
    // Larger frame + tick budget — the loop runs ~440 iterations plus L11
    // probes (fork/clone/mmap/ftruncate/cgroup). Budget matches a heavyweight
    // smoke; if synfull starves itself the scheduler will kill the slot and
    // the boot log will say so.
    const u64 pid =
        core::SpawnElfLinux("synfull", fs::generated::kBinSynfullElfBytes, fs::generated::kBinSynfullElfBytes_len, caps,
                            fs::RamfsTrustedRoot(), /*frame_budget=*/128, core::kTickBudgetSandbox * 6);
    if (pid == 0)
    {
        arch::SerialWrite("[linux] SpawnElfLinux FAILED for synfull\n");
    }
    else
    {
        arch::SerialWrite("[linux] queued synfull: exhaustive 0..462 exerciser, expect [full] lines\n");
    }
}

void SpawnSynprocElf()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnSynprocElf");

    // fork + clone, socketpair; stdout reaches COM1 only with kCapSerialConsole.
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSpawnThread);
    core::CapSetAdd(caps, core::kCapNet);
    core::CapSetAdd(caps, core::kCapSerialConsole);
    const u64 pid =
        core::SpawnElfLinux("synproc", fs::generated::kBinSynprocElfBytes, fs::generated::kBinSynprocElfBytes_len, caps,
                            fs::RamfsTrustedRoot(), /*frame_budget=*/128, core::kTickBudgetSandbox * 6);
    if (pid == 0)
        arch::SerialWrite("[linux] SpawnElfLinux FAILED for synproc\n");
    else
        arch::SerialWrite("[linux] queued synproc: process probes, expect [synproc] lines\n");
}

// Translation-unit exerciser. Three syscalls that the primary
// Linux dispatcher doesn't handle, so the TU gets a chance:
//   sys_madvise(0x7f000000, 4096, 0)  -> no-op translation
//   sys_rseq(0, 0, 0, 0)              -> deliberate -ENOSYS
//   sys_chmod(0xdeadbeef, 0x755, 0, 0, 0, 0) -> MISS (TU doesn't
//     handle it either — boot log gets one [linux-miss] line with
//     name="chmod" and all six arg registers)
//   exit_group(0x42)
// The boot log shows both [translate] lines + one [linux-miss]
// line; re-run shows the same lines, so grep "[linux-miss]" reveals
// every Linux syscall the running PE/ELF actually reaches that the
// kernel doesn't implement (a live "what do we still need?" list).
constexpr u8 kTranslatePayload[] = {
    // sys_madvise(0x7F000000, 0x1000, 0)
    0xB8, 0x1C, 0x00, 0x00, 0x00, // mov eax, 28
    0xBF, 0x00, 0x00, 0x00, 0x7F, // mov edi, 0x7F000000
    0xBE, 0x00, 0x10, 0x00, 0x00, // mov esi, 0x1000
    0x31, 0xD2,                   // xor edx, edx
    0x0F, 0x05,                   // syscall
    // sys_rseq(0, 0, 0, 0)
    0xB8, 0x4E, 0x01, 0x00, 0x00, // mov eax, 334
    0x31, 0xFF,                   // xor edi, edi
    0x31, 0xF6,                   // xor esi, esi
    0x31, 0xD2,                   // xor edx, edx
    0x0F, 0x05,                   // syscall
    // sys_chmod(0xDEADBEEF, 0x755)  — genuine TU miss
    0xB8, 0x5A, 0x00, 0x00, 0x00, // mov eax, 90
    0xBF, 0xEF, 0xBE, 0xAD, 0xDE, // mov edi, 0xDEADBEEF
    0xBE, 0x55, 0x07, 0x00, 0x00, // mov esi, 0x755
    0x0F, 0x05,                   // syscall
    // exit_group(0x42)
    0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231
    0xBF, 0x42, 0x00, 0x00, 0x00, // mov edi, 0x42
    0x0F, 0x05,                   // syscall
    0x0F, 0x0B,                   // ud2
};

void SpawnRing3LinuxTranslateSmoke()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnRing3LinuxTranslateSmoke");

    auto as_r = AddressSpaceCreate(/*frame_budget=*/16);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "AddressSpaceCreate failed");
        return;
    }
    const PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        core::DebugPanicOrWarn("linux/smoke", "frame alloc failed");
        return;
    }
    auto* code_direct = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        code_direct[i] = 0;
    for (u64 i = 0; i < sizeof(kTranslatePayload); ++i)
        code_direct[i] = kTranslatePayload[i];

    // Per-process AS, so VA can match the mmap-smoke without conflict.
    const u64 code_va = 0x0000'6A00'0000'0000ull;
    const u64 stack_va = code_va + 0x10000;
    AddressSpaceMapUserPage(as, code_va, code_frame, mm::kPagePresent | mm::kPageUser);
    AddressSpaceMapUserPage(as, stack_va, stack_frame,
                            mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);
    Process* proc = ProcessCreate("linux-translate-smoke", as, core::CapSetEmpty(), fs::RamfsSandboxRoot(), code_va,
                                  stack_va, core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "ProcessCreate failed");
        return;
    }
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = code_va + 0x100'0000ull;
    proc->linux_brk_current = proc->linux_brk_base;
    proc->linux_mmap_cursor = 0x0000'7200'0000'0000ull;
    arch::SerialWrite("[linux] queued ring3 translate smoke: madvise + rseq + exit\n");
    sched::SchedCreateUser(&core::Ring3UserEntry, nullptr, "linux-translate-smoke", proc);
}


// Extend-write smoke. Opens HELLO.TXT, seeks to EOF, mmaps a
// scratch page, writes "EXT\n" via sys_write's extend branch
// (Fat32AppendAtPath), closes, exits with distinctive code 0x52.
// The on-boot success signal is the exit_group log line:
//   [linux] exit_group status=0x52
// Any failure (open fail, lseek reject, short-write) eithe
// doesn't reach exit_group or exits with a different path.
//
// Deliberately avoids a final write(1, "extended\n", ...) — the
// extra LEA-displacement math after many syscall sequences is
// error-prone to hand-encode; the exit code is a robust signal.
//
// Byte layout (150 bytes total):
//   0..20   : open("HELLO.TXT", 0, 0)        (LEA rdi disp = 0x80)
//   21..37  : lseek(fd, 0, SEEK_END)
//   38..74  : mmap(NULL, 4096, ...) + mov r12, rax
//   75..97  : store "EXT\n" into *r12
//   98..115 : write(fd, r12, 4)  -- extend path
//   116..125: close(fd)
//   126..137: exit_group(0x52)
//   138..139: ud2
//   140..149: "HELLO.TXT\0"  (path — LEA disp = 140-12 = 128 = 0x80)
constexpr u8 kExtendPayload[] = {
    // open("HELLO.TXT", 0, 0)
    0xB8,
    0x02,
    0x00,
    0x00,
    0x00, // mov eax, 2
    0x48,
    0x8D,
    0x3D,
    0x80,
    0x00,
    0x00,
    0x00, // lea rdi, [rip+0x80]
    0x31,
    0xF6, // xor esi, esi
    0x31,
    0xD2, // xor edx, edx
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC5, // mov r13, rax  (fd)
    // lseek(r13, 0, SEEK_END=2)
    0xB8,
    0x08,
    0x00,
    0x00,
    0x00, // mov eax, 8
    0x44,
    0x89,
    0xEF, // mov edi, r13d
    0x31,
    0xF6, // xor esi, esi
    0xBA,
    0x02,
    0x00,
    0x00,
    0x00, // mov edx, 2
    0x0F,
    0x05, // syscall
    // mmap(NULL, 4096, 3, 0x22, -1, 0) -> r12
    0xB8,
    0x09,
    0x00,
    0x00,
    0x00, // mov eax, 9
    0x31,
    0xFF, // xor edi, edi
    0xBE,
    0x00,
    0x10,
    0x00,
    0x00, // mov esi, 0x1000
    0xBA,
    0x03,
    0x00,
    0x00,
    0x00, // mov edx, 3
    0x41,
    0xBA,
    0x22,
    0x00,
    0x00,
    0x00, // mov r10d, 0x22
    0x41,
    0xB8,
    0xFF,
    0xFF,
    0xFF,
    0xFF, // mov r8d, -1
    0x45,
    0x31,
    0xC9, // xor r9d, r9d
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC4, // mov r12, rax
    // Store "EXT\n" into *r12
    0x41,
    0xC6,
    0x04,
    0x24,
    0x45, // [r12+0] = 'E'
    0x41,
    0xC6,
    0x44,
    0x24,
    0x01,
    0x58, // [r12+1] = 'X'
    0x41,
    0xC6,
    0x44,
    0x24,
    0x02,
    0x54, // [r12+2] = 'T'
    0x41,
    0xC6,
    0x44,
    0x24,
    0x03,
    0x0A, // [r12+3] = '\n'
    // write(r13, r12, 4)  -- exercises extend path
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1
    0x44,
    0x89,
    0xEF, // mov edi, r13d
    0x4C,
    0x89,
    0xE6, // mov rsi, r12
    0xBA,
    0x04,
    0x00,
    0x00,
    0x00, // mov edx, 4
    0x0F,
    0x05, // syscall
    // close(r13)
    0xB8,
    0x03,
    0x00,
    0x00,
    0x00, // mov eax, 3
    0x44,
    0x89,
    0xEF, // mov edi, r13d
    0x0F,
    0x05, // syscall
    // exit_group(0x52) — distinctive exit code
    0xB8,
    0xE7,
    0x00,
    0x00,
    0x00, // mov eax, 231
    0xBF,
    0x52,
    0x00,
    0x00,
    0x00, // mov edi, 0x52
    0x0F,
    0x05, // syscall
    0x0F,
    0x0B, // ud2
    // "HELLO.TXT\0"
    'H',
    'E',
    'L',
    'L',
    'O',
    '.',
    'T',
    'X',
    'T',
    0,
};

static_assert(sizeof(kExtendPayload) == 150, "kExtendPayload layout drifted");

void SpawnRing3LinuxExtendSmoke()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnRing3LinuxExtendSmoke");

    auto as_r = AddressSpaceCreate(/*frame_budget=*/16);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "AddressSpaceCreate failed");
        return;
    }
    const PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        core::DebugPanicOrWarn("linux/smoke", "frame alloc failed");
        return;
    }
    auto* code_direct = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        code_direct[i] = 0;
    for (u64 i = 0; i < sizeof(kExtendPayload); ++i)
        code_direct[i] = kExtendPayload[i];

    const u64 code_va = 0x0000'6B00'0000'0000ull;
    const u64 stack_va = code_va + 0x10000;
    AddressSpaceMapUserPage(as, code_va, code_frame, mm::kPagePresent | mm::kPageUser);
    AddressSpaceMapUserPage(as, stack_va, stack_frame,
                            mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);
    core::CapSet extend_caps = core::CapSetEmpty();
    core::CapSetAdd(extend_caps, core::kCapFsRead);
    core::CapSetAdd(extend_caps, core::kCapFsWrite);
    Process* proc = ProcessCreate("linux-extend-smoke", as, extend_caps, fs::RamfsTrustedRoot(), code_va, stack_va,
                                  core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "ProcessCreate failed");
        return;
    }
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = code_va + 0x100'0000ull;
    proc->linux_brk_current = proc->linux_brk_base;
    proc->linux_mmap_cursor = 0x0000'7300'0000'0000ull;
    arch::SerialWrite("[linux] queued ring3 extend smoke: open+lseek+write-past-EOF\n");
    sched::SchedCreateUser(&core::Ring3UserEntry, nullptr, "linux-extend-smoke", proc);
}

namespace
{

// /dev/tty serial-gate smoke (deep-pass B-S19 follow-up). Each payload is
// open("/dev/tty", O_WRONLY) -> write(fd, msg, len) -> exit_group(write rc).
// /dev/tty is COM1, so the write must pass the kCapSerialConsole gate.
//   - The capless payload's message is a "] FAIL" line: if the gate ever
//     regresses, the line reaches COM1 and the boot-smoke forbidden list
//     fails the row. With the gate, the write returns -EACCES (exit status
//     0x...fff3) and "[linux] denied tty-write" is logged instead.
//   - The cap-holder payload is the positive control: its PASS line proves
//     the open + write path itself works, so the missing FAIL line is the
//     gate and not a broken open.
// Byte layout: 58 bytes of code, then "/dev/tty\0", then the message; both
// LEAs are RIP-relative (generated with a two-pass assembler script).
constexpr u8 kDevTtyCaplessPayload[] = {
    0xB8,
    0x02,
    0x00,
    0x00,
    0x00, // mov eax, 2 (sys_open)
    0x48,
    0x8D,
    0x3D,
    0x2E,
    0x00,
    0x00,
    0x00, // lea rdi, [rip+path]
    0xBE,
    0x01,
    0x00,
    0x00,
    0x00, // mov esi, 1 (O_WRONLY)
    0x31,
    0xD2, // xor edx, edx (mode=0)
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC4, // mov r12, rax (fd)
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1 (sys_write)
    0x4C,
    0x89,
    0xE7, // mov rdi, r12
    0x48,
    0x8D,
    0x35,
    0x1C,
    0x00,
    0x00,
    0x00, // lea rsi, [rip+msg]
    0xBA,
    0x3F,
    0x00,
    0x00,
    0x00, // mov edx, len(msg)
    0x0F,
    0x05, // syscall
    0x48,
    0x89,
    0xC7, // mov rdi, rax (exit status = write rc)
    0xB8,
    0xE7,
    0x00,
    0x00,
    0x00, // mov eax, 231 (sys_exit_group)
    0x0F,
    0x05, // syscall
    0x0F,
    0x0B, // ud2
    // "/dev/tty\0"
    0x2F,
    0x64,
    0x65,
    0x76,
    0x2F,
    0x74,
    0x74,
    0x79,
    0x00,
    // '[linux-devtty-smoke] FAIL: capless /dev/tty write reached COM1' + newline
    0x5B,
    0x6C,
    0x69,
    0x6E,
    0x75,
    0x78,
    0x2D,
    0x64,
    0x65,
    0x76,
    0x74,
    0x74,
    0x79,
    0x2D,
    0x73,
    0x6D,
    0x6F,
    0x6B,
    0x65,
    0x5D,
    0x20,
    0x46,
    0x41,
    0x49,
    0x4C,
    0x3A,
    0x20,
    0x63,
    0x61,
    0x70,
    0x6C,
    0x65,
    0x73,
    0x73,
    0x20,
    0x2F,
    0x64,
    0x65,
    0x76,
    0x2F,
    0x74,
    0x74,
    0x79,
    0x20,
    0x77,
    0x72,
    0x69,
    0x74,
    0x65,
    0x20,
    0x72,
    0x65,
    0x61,
    0x63,
    0x68,
    0x65,
    0x64,
    0x20,
    0x43,
    0x4F,
    0x4D,
    0x31,
    0x0A,
};

constexpr u8 kDevTtyCapHolderPayload[] = {
    0xB8,
    0x02,
    0x00,
    0x00,
    0x00, // mov eax, 2 (sys_open)
    0x48,
    0x8D,
    0x3D,
    0x2E,
    0x00,
    0x00,
    0x00, // lea rdi, [rip+path]
    0xBE,
    0x01,
    0x00,
    0x00,
    0x00, // mov esi, 1 (O_WRONLY)
    0x31,
    0xD2, // xor edx, edx (mode=0)
    0x0F,
    0x05, // syscall
    0x49,
    0x89,
    0xC4, // mov r12, rax (fd)
    0xB8,
    0x01,
    0x00,
    0x00,
    0x00, // mov eax, 1 (sys_write)
    0x4C,
    0x89,
    0xE7, // mov rdi, r12
    0x48,
    0x8D,
    0x35,
    0x1C,
    0x00,
    0x00,
    0x00, // lea rsi, [rip+msg]
    0xBA,
    0x42,
    0x00,
    0x00,
    0x00, // mov edx, len(msg)
    0x0F,
    0x05, // syscall
    0x48,
    0x89,
    0xC7, // mov rdi, rax (exit status = write rc)
    0xB8,
    0xE7,
    0x00,
    0x00,
    0x00, // mov eax, 231 (sys_exit_group)
    0x0F,
    0x05, // syscall
    0x0F,
    0x0B, // ud2
    // "/dev/tty\0"
    0x2F,
    0x64,
    0x65,
    0x76,
    0x2F,
    0x74,
    0x74,
    0x79,
    0x00,
    // '[linux-devtty-smoke] PASS: cap-holder /dev/tty write reached COM1' + newline
    0x5B,
    0x6C,
    0x69,
    0x6E,
    0x75,
    0x78,
    0x2D,
    0x64,
    0x65,
    0x76,
    0x74,
    0x74,
    0x79,
    0x2D,
    0x73,
    0x6D,
    0x6F,
    0x6B,
    0x65,
    0x5D,
    0x20,
    0x50,
    0x41,
    0x53,
    0x53,
    0x3A,
    0x20,
    0x63,
    0x61,
    0x70,
    0x2D,
    0x68,
    0x6F,
    0x6C,
    0x64,
    0x65,
    0x72,
    0x20,
    0x2F,
    0x64,
    0x65,
    0x76,
    0x2F,
    0x74,
    0x74,
    0x79,
    0x20,
    0x77,
    0x72,
    0x69,
    0x74,
    0x65,
    0x20,
    0x72,
    0x65,
    0x61,
    0x63,
    0x68,
    0x65,
    0x64,
    0x20,
    0x43,
    0x4F,
    0x4D,
    0x31,
    0x0A,
};

void SpawnDevTtyPayload(const char* name, const u8* payload, u64 payload_len, core::CapSet caps)
{
    auto as_r = AddressSpaceCreate(/*frame_budget=*/16);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "AddressSpaceCreate failed");
        return;
    }
    const PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        core::DebugPanicOrWarn("linux/smoke", "frame allocation failed");
        return;
    }
    auto* code_direct = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        code_direct[i] = 0;
    for (u64 i = 0; i < payload_len; ++i)
        code_direct[i] = payload[i];

    const u64 code_va = 0x0000'6C00'0000'0000ull;
    const u64 stack_va = code_va + 0x10000;
    AddressSpaceMapUserPage(as, code_va, code_frame, mm::kPagePresent | mm::kPageUser);
    AddressSpaceMapUserPage(as, stack_va, stack_frame,
                            mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);
    Process* proc = ProcessCreate(name, as, caps, fs::RamfsSandboxRoot(), code_va, stack_va, core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "ProcessCreate failed");
        return;
    }
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = code_va + 0x100'0000ull;
    proc->linux_brk_current = proc->linux_brk_base;
    proc->linux_mmap_cursor = 0x0000'7400'0000'0000ull;
    sched::SchedCreateUser(&core::Ring3UserEntry, nullptr, name, proc);
}

void SpawnDevTtyGateSmokes()
{
    // Capless: no kCapSerialConsole (and no FsRead: /dev/* needs none).
    SpawnDevTtyPayload("linux-devtty-deny", kDevTtyCaplessPayload, sizeof(kDevTtyCaplessPayload), core::CapSetEmpty());
    core::CapSet holder = core::CapSetEmpty();
    core::CapSetAdd(holder, core::kCapSerialConsole);
    SpawnDevTtyPayload("linux-devtty-allow", kDevTtyCapHolderPayload, sizeof(kDevTtyCapHolderPayload), holder);
    arch::SerialWrite("[linux] queued /dev/tty gate smokes: linux-devtty-deny (capless), linux-devtty-allow\n");
}

// vfork probe. Parent: t0 = clock_gettime(MONOTONIC) (checked == 0); pid =
// vfork(); immediately calls t1 = clock_gettime(MONOTONIC, rsp+16) WITHOUT
// touching [rsp+16] from ring 3 first -- exercising FL-mm-copytouser-cow
// (mm::CopyToUser resolving kPageUserCow on the untouched post-fork parent
// stack page); require signed t1 - t0 >= 250 ms (the child sleeps 300 ms
// before exit_group, so an unsuspended parent sees ~0); then wait4(pid) must
// return pid with status 0x5A00. Child: nanosleep(300 ms); exit_group(0x5A).
// Prints VFORK-OK or VFORK-FAIL-C/T/W/S <r13_hex> <val_hex>.
// clang-format off
constexpr u8 kVforkPayload[] = {
    0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00, 0xB8, 0xE4, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00,
    0x00, 0x48, 0x89, 0xE6, 0x0F, 0x05, 0x49, 0x89, 0xC7, 0x40, 0xB5, 0x43, 0x48, 0x85, 0xC0, 0x0F,
    0x85, 0xC3, 0x00, 0x00, 0x00, 0xB8, 0x3A, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x48, 0x85, 0xC0, 0x0F,
    0x84, 0x4F, 0x01, 0x00, 0x00, 0x49, 0x89, 0xC5, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x90, 0xB8, 0xE4, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x74, 0x24, 0x10,
    0x0F, 0x05, 0x49, 0x89, 0xC7, 0x40, 0xB5, 0x43, 0x48, 0x85, 0xC0, 0x0F, 0x85, 0x87, 0x00, 0x00,
    0x00, 0x48, 0x8B, 0x44, 0x24, 0x10, 0x48, 0x2B, 0x04, 0x24, 0x48, 0x69, 0xC0, 0x00, 0xCA, 0x9A,
    0x3B, 0x48, 0x03, 0x44, 0x24, 0x18, 0x48, 0x2B, 0x44, 0x24, 0x08, 0x49, 0x89, 0xC7, 0x40, 0xB5,
    0x54, 0x48, 0x3D, 0x80, 0xB2, 0xE6, 0x0E, 0x0F, 0x8C, 0x5B, 0x00, 0x00, 0x00, 0xB8, 0x3D, 0x00,
    0x00, 0x00, 0x4C, 0x89, 0xEF, 0x48, 0x8D, 0x74, 0x24, 0x20, 0x31, 0xD2, 0x45, 0x31, 0xD2, 0x0F,
    0x05, 0x49, 0x89, 0xC7, 0x40, 0xB5, 0x57, 0x4C, 0x39, 0xE8, 0x0F, 0x85, 0x38, 0x00, 0x00, 0x00,
    0x8B, 0x44, 0x24, 0x20, 0x41, 0x89, 0xC7, 0x40, 0xB5, 0x53, 0x3D, 0x00, 0x5A, 0x00, 0x00, 0x0F,
    0x85, 0x23, 0x00, 0x00, 0x00, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x48,
    0x8D, 0x35, 0xDC, 0x00, 0x00, 0x00, 0xBA, 0x09, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xB8, 0xE7, 0x00,
    0x00, 0x00, 0x31, 0xFF, 0x0F, 0x05, 0x0F, 0x0B, 0x48, 0x8B, 0x05, 0xCC, 0x00, 0x00, 0x00, 0x48,
    0x89, 0x44, 0x24, 0x28, 0x8B, 0x05, 0xC9, 0x00, 0x00, 0x00, 0x89, 0x44, 0x24, 0x30, 0x40, 0x88,
    0x6C, 0x24, 0x33, 0xC6, 0x44, 0x24, 0x34, 0x20, 0x4C, 0x89, 0xEB, 0x48, 0x8D, 0x74, 0x24, 0x35,
    0xB9, 0x10, 0x00, 0x00, 0x00, 0x48, 0xC1, 0xC3, 0x04, 0x89, 0xD8, 0x83, 0xE0, 0x0F, 0x3C, 0x0A,
    0x72, 0x02, 0x04, 0x07, 0x04, 0x30, 0x88, 0x06, 0x48, 0xFF, 0xC6, 0xFF, 0xC9, 0x75, 0xE6, 0xC6,
    0x44, 0x24, 0x45, 0x20, 0x4C, 0x89, 0xFB, 0x48, 0x8D, 0x74, 0x24, 0x46, 0xB9, 0x10, 0x00, 0x00,
    0x00, 0x48, 0xC1, 0xC3, 0x04, 0x89, 0xD8, 0x83, 0xE0, 0x0F, 0x3C, 0x0A, 0x72, 0x02, 0x04, 0x07,
    0x04, 0x30, 0x88, 0x06, 0x48, 0xFF, 0xC6, 0xFF, 0xC9, 0x75, 0xE6, 0xC6, 0x44, 0x24, 0x56, 0x0A,
    0xB8, 0x01, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x74, 0x24, 0x28, 0xBA,
    0x2F, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x05, 0x0F, 0x0B, 0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x44,
    0x24, 0x38, 0x00, 0xA3, 0xE1, 0x11, 0xB8, 0x23, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x7C, 0x24, 0x30,
    0x31, 0xF6, 0x0F, 0x05, 0xB8, 0xE7, 0x00, 0x00, 0x00, 0xBF, 0x5A, 0x00, 0x00, 0x00, 0x0F, 0x05,
    0x0F, 0x0B, 0x56, 0x46, 0x4F, 0x52, 0x4B, 0x2D, 0x4F, 0x4B, 0x0A, 0x56, 0x46, 0x4F, 0x52, 0x4B,
    0x2D, 0x46, 0x41, 0x49, 0x4C, 0x2D, 0x3F,
};
static_assert(sizeof(kVforkPayload) == 455, "kVforkPayload offsets drifted");

// membarrier probe: PRIVATE_EXPEDITED before registration -> -EPERM (-1);
// REGISTER_PRIVATE_EXPEDITED -> 0; PRIVATE_EXPEDITED -> 0; QUERY -> 25.
// Prints MEMBAR-OK / MEMBAR-FAIL. fail -> 126, msgs at 164 / 174.
constexpr u8 kMembarrierPayload[] = {
    0xB8, 0x44, 0x01, 0x00, 0x00,             // mov eax, 324 ; membarrier
    0xBF, 0x08, 0x00, 0x00, 0x00,             // mov edi, 8   ; PRIVATE_EXPEDITED
    0x31, 0xF6,                               // xor esi, esi
    0x0F, 0x05,                               // syscall
    0x48, 0x83, 0xF8, 0xFF,                   // cmp rax, -1 ; -EPERM
    0x0F, 0x85, 0x66, 0x00, 0x00, 0x00,       // jne fail (126)
    0xB8, 0x44, 0x01, 0x00, 0x00,             // mov eax, 324
    0xBF, 0x10, 0x00, 0x00, 0x00,             // mov edi, 16  ; REGISTER_PRIVATE_EXPEDITED
    0x31, 0xF6,                               // xor esi, esi
    0x0F, 0x05,                               // syscall
    0x48, 0x85, 0xC0,                         // test rax, rax
    0x0F, 0x85, 0x4F, 0x00, 0x00, 0x00,       // jne fail (126)
    0xB8, 0x44, 0x01, 0x00, 0x00,             // mov eax, 324
    0xBF, 0x08, 0x00, 0x00, 0x00,             // mov edi, 8
    0x31, 0xF6,                               // xor esi, esi
    0x0F, 0x05,                               // syscall
    0x48, 0x85, 0xC0,                         // test rax, rax
    0x0F, 0x85, 0x38, 0x00, 0x00, 0x00,       // jne fail (126)
    0xB8, 0x44, 0x01, 0x00, 0x00,             // mov eax, 324
    0x31, 0xFF,                               // xor edi, edi ; QUERY
    0x31, 0xF6,                               // xor esi, esi
    0x0F, 0x05,                               // syscall
    0x48, 0x83, 0xF8, 0x19,                   // cmp rax, 25
    0x0F, 0x85, 0x23, 0x00, 0x00, 0x00,       // jne fail (126)
    // ok (91)
    0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
    0xBF, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0x48, 0x8D, 0x35, 0x38, 0x00, 0x00, 0x00, // lea rsi, [rip+ok_msg]
    0xBA, 0x0A, 0x00, 0x00, 0x00,             // mov edx, 10
    0x0F, 0x05,                               // syscall
    0xB8, 0xE7, 0x00, 0x00, 0x00,             // mov eax, 231
    0x31, 0xFF,                               // xor edi, edi
    0x0F, 0x05,                               // syscall
    0x0F, 0x0B,                               // ud2
    // fail (126)
    0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
    0xBF, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0x48, 0x8D, 0x35, 0x1F, 0x00, 0x00, 0x00, // lea rsi, [rip+fail_msg]
    0xBA, 0x0C, 0x00, 0x00, 0x00,             // mov edx, 12
    0x0F, 0x05,                               // syscall
    0xB8, 0xE7, 0x00, 0x00, 0x00,             // mov eax, 231
    0xBF, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0x0F, 0x05,                               // syscall
    0x0F, 0x0B,                               // ud2
    'M', 'E', 'M', 'B', 'A', 'R', '-', 'O', 'K', '\n',           // 164
    'M', 'E', 'M', 'B', 'A', 'R', '-', 'F', 'A', 'I', 'L', '\n', // 174
};
static_assert(sizeof(kMembarrierPayload) == 186, "kMembarrierPayload offsets drifted");
// clang-format on

void SpawnLinuxVforkProbe()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole);
    core::CapSetAdd(caps, core::kCapSpawnThread);
    SpawnDevTtyPayload("lx-vfork", kVforkPayload, sizeof(kVforkPayload), caps);
    arch::SerialWrite("[linux-smoke] vfork probe spawned\n");
}

void SpawnLinuxMembarrierProbe()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole);
    SpawnDevTtyPayload("lx-membar", kMembarrierPayload, sizeof(kMembarrierPayload), caps);
    arch::SerialWrite("[linux-smoke] membarrier probe spawned\n");
}

} // namespace

void SpawnRing3LinuxSmoke()
{
    KLOG_TRACE_SCOPE("linux/smoke", "SpawnRing3LinuxSmoke");
    using arch::SerialWrite;

    auto as_r = AddressSpaceCreate(/*frame_budget=*/16);
    AddressSpace* as = as_r.has_value() ? as_r.value() : nullptr;
    if (as == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "AddressSpaceCreate failed");
        return;
    }
    const PhysAddr code_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    const PhysAddr stack_frame = mm::AllocateFrame().value_or(mm::kNullFrame);
    if (code_frame == mm::kNullFrame || stack_frame == mm::kNullFrame)
    {
        core::DebugPanicOrWarn("linux/smoke", "frame allocation failed");
        return;
    }

    // Populate the code page directly via the phys→direct-map alias.
    // The page starts zeroed (AllocateFrame guarantees this — see
    // the frame allocator); copy the payload bytes in at offset 0.
    auto* code_direct = static_cast<u8*>(mm::PhysToVirt(code_frame));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        code_direct[i] = 0;
    for (u64 i = 0; i < sizeof(kPayload); ++i)
        code_direct[i] = kPayload[i];

    // Same page flags as the native smoke: code is RX + User,
    // stack is RW + User + NX.
    AddressSpaceMapUserPage(as, kCodeVa, code_frame, mm::kPagePresent | mm::kPageUser);
    AddressSpaceMapUserPage(as, kStackVa, stack_frame,
                            mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);

    // Minimal caps — smoke doesn't need filesystem / networking.
    // Its "MOK" / "hello linux!" stdout lines reach COM1 only with
    // kCapSerialConsole (same gate as native SYS_WRITE).
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapSerialConsole);
    Process* proc =
        ProcessCreate("linux-smoke", as, caps, fs::RamfsSandboxRoot(), kCodeVa, kStackVa, core::kTickBudgetSandbox);
    if (proc == nullptr)
    {
        core::DebugPanicOrWarn("linux/smoke", "ProcessCreate failed");
        return;
    }
    // Flip ABI flavor — this tells the syscall entry plumbing the
    // task's `syscall` instruction should route through the Linux
    // dispatcher rather than (hypothetically) falling back to the
    // native int-0x80 path.
    proc->abi_flavor = kAbiLinux;
    proc->linux_brk_base = kBrkBase;
    proc->linux_brk_current = kBrkBase;
    proc->linux_mmap_cursor = kMmapBase;

    arch::SerialWrite("[linux] queued ring3 smoke: mmap + write + exit_group via syscall\n");
    sched::SchedCreateUser(&core::Ring3UserEntry, nullptr, "linux-smoke", proc);

    SpawnDevTtyGateSmokes();
    SpawnLinuxVforkProbe();
    SpawnLinuxMembarrierProbe();
}

} // namespace duetos::subsystems::linux
