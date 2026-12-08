// SPDX-License-Identifier: MIT
//
// tests/host/test_linux_ipc_signal_depth_wave25.cpp
//
// Wave 25 Track 13 host unit tests covering Linux subsystem depth & GAP closures:
//   - kernel/subsystems/linux/signal_deliver.h & signal_deliver.cpp:
//       * Exact Linux x86_64 siginfo_t (128B), stack_t (24B), mcontext_t (256B),
//         and ucontext_t (424B) struct sizes, field offsets, population, and
//         SA_SIGINFO handler ucontext_t register/sigmask round-trip.
//       * sigaltstack(2) validation (MINSIGSTKSZ=2048, SS_DISABLE, SS_ONSTACK,
//         EPERM on-stack modification guard, canonical user-VA bounds) and
//         SA_ONSTACK signal frame RSP switching + nested on-altstack preservation.
//   - kernel/subsystems/linux/msg_queues.cpp:
//       * Exact Linux x86_64 ipc64_perm (48B) & msqid64_ds (120B) ABI offsets,
//         IPC_STAT fill, IPC_SET qbytes/perm validation & mode masking.
//       * Exact Linux x86_64 mq_attr (64B) ABI offsets, mq_setattr O_NONBLOCK
//         flag validation & OFD status-flag toggle preserving other flags.
//   - kernel/subsystems/linux/sysv_ipc.cpp:
//       * Exact Linux x86_64 shmid64_ds (112B) & semid64_ds (104B) ABI offsets,
//         IPC_STAT fill, and IPC_SET permission updates.
//   - kernel/subsystems/linux/extra_syscalls.cpp:
//       * mseal(2) page-alignment, non-zero flags, overflow, canonical user-VA
//         validation, per-PID bounded sealed-range tracking, out-of-order
//         coalescing, overlap detection, PID isolation, capacity limits, and
//         per-process cleanup.
//
// Compiles cleanly under both:
//   Clang-18: -std=c++23 -Wall -Wextra -Wpedantic -Werror -Wshadow
//             -Wconversion -Wsign-conversion -fsanitize=address,undefined
//   MSVC:     /std:c++23 /W4 /WX /wd4127

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"
#include "subsystems/linux/signal_deliver.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

using namespace duetos;
using namespace duetos::subsystems::linux::internal;

namespace
{

void TestSysvIpcAbiLayoutsAndRoundTrips()
{
    // Exact Linux x86_64 struct ipc64_perm (48 bytes).
    EXPECT_EQ(sizeof(LinuxIpc64Perm), 48u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, key), 0u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, uid), 4u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, gid), 8u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, cuid), 12u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, cgid), 16u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, mode), 20u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, seq), 24u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, unused1), 32u);
    EXPECT_EQ(offsetof(LinuxIpc64Perm, unused2), 40u);

    // Exact Linux x86_64 struct msqid64_ds (120 bytes).
    EXPECT_EQ(sizeof(LinuxMsqid64Ds), 120u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_perm), 0u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_stime), 48u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_rtime), 56u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_ctime), 64u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_cbytes), 72u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_qnum), 80u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_qbytes), 88u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_lspid), 96u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, msg_lrpid), 100u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, unused4), 104u);
    EXPECT_EQ(offsetof(LinuxMsqid64Ds, unused5), 112u);

    // Exact Linux x86_64 struct shmid64_ds (112 bytes).
    EXPECT_EQ(sizeof(LinuxShmid64Ds), 112u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_perm), 0u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_segsz), 48u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_atime), 56u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_dtime), 64u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_ctime), 72u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_cpid), 80u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_lpid), 84u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, shm_nattch), 88u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, unused4), 96u);
    EXPECT_EQ(offsetof(LinuxShmid64Ds, unused5), 104u);

    // Exact Linux x86_64 struct semid64_ds (104 bytes — x86_64 has 8B pads after otime/ctime).
    EXPECT_EQ(sizeof(LinuxSemid64Ds), 104u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, sem_perm), 0u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, sem_otime), 48u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, unused1), 56u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, sem_ctime), 64u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, unused2), 72u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, sem_nsems), 80u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, unused3), 88u);
    EXPECT_EQ(offsetof(LinuxSemid64Ds, unused4), 96u);

    // msqid64_ds IPC_STAT fill + IPC_SET validation/apply.
    LinuxMsqid64Ds mq_ds{};
    LinuxFillMsqid64Ds(&mq_ds, 0x1234, 1000u, 1001u, 0u, 0u, 0xFFFFu, 7u, 111, 222, 333, 512u, 2u, 16384u, 42, 43);
    EXPECT_EQ(mq_ds.msg_perm.key, 0x1234);
    EXPECT_EQ(mq_ds.msg_perm.uid, 1000u);
    EXPECT_EQ(mq_ds.msg_perm.gid, 1001u);
    EXPECT_EQ(mq_ds.msg_perm.mode, 0777u); // high bits stripped
    EXPECT_EQ(mq_ds.msg_perm.seq, u16{7});
    EXPECT_EQ(mq_ds.msg_stime, 111);
    EXPECT_EQ(mq_ds.msg_rtime, 222);
    EXPECT_EQ(mq_ds.msg_ctime, 333);
    EXPECT_EQ(mq_ds.msg_cbytes, 512u);
    EXPECT_EQ(mq_ds.msg_qnum, 2u);
    EXPECT_EQ(mq_ds.msg_qbytes, 16384u);
    EXPECT_EQ(mq_ds.msg_lspid, 42);
    EXPECT_EQ(mq_ds.msg_lrpid, 43);

    EXPECT_EQ(LinuxValidateMsqidSet(0u, 16384u, false), 0);
    EXPECT_EQ(LinuxValidateMsqidSet(4096u, 16384u, false), 0);
    EXPECT_EQ(LinuxValidateMsqidSet(16384u, 16384u, false), 0);
    EXPECT_EQ(LinuxValidateMsqidSet(16385u, 16384u, false), -1); // -EPERM for unprivileged
    EXPECT_EQ(LinuxValidateMsqidSet(16385u, 16384u, true), -22); // -EINVAL past hard ring ceiling

    u32 uid = 0u;
    u32 gid = 0u;
    u32 mode = 0600u;
    LinuxIpc64Perm set_perm{};
    set_perm.uid = 500u;
    set_perm.gid = 600u;
    set_perm.mode = 0x1000u | 0644u;
    LinuxApplyIpcPermSet(&uid, &gid, &mode, set_perm);
    EXPECT_EQ(uid, 500u);
    EXPECT_EQ(gid, 600u);
    EXPECT_EQ(mode, 0644u);

    // shmid64_ds round-trip.
    LinuxShmid64Ds shm_ds{};
    LinuxFillShmid64Ds(&shm_ds, 0x5678, uid, gid, 10u, 20u, mode, 3u, 8192u, 10, 20, 30, 100, 101, 2u);
    EXPECT_EQ(shm_ds.shm_perm.key, 0x5678);
    EXPECT_EQ(shm_ds.shm_perm.uid, 500u);
    EXPECT_EQ(shm_ds.shm_perm.gid, 600u);
    EXPECT_EQ(shm_ds.shm_perm.cuid, 10u);
    EXPECT_EQ(shm_ds.shm_perm.cgid, 20u);
    EXPECT_EQ(shm_ds.shm_perm.mode, 0644u);
    EXPECT_EQ(shm_ds.shm_segsz, 8192u);
    EXPECT_EQ(shm_ds.shm_atime, 10);
    EXPECT_EQ(shm_ds.shm_dtime, 20);
    EXPECT_EQ(shm_ds.shm_ctime, 30);
    EXPECT_EQ(shm_ds.shm_cpid, 100);
    EXPECT_EQ(shm_ds.shm_lpid, 101);
    EXPECT_EQ(shm_ds.shm_nattch, 2u);

    // semid64_ds round-trip.
    LinuxSemid64Ds sem_ds{};
    LinuxFillSemid64Ds(&sem_ds, 0x9ABC, uid, gid, 1u, 2u, 0660u, 9u, 55, 66, 4u);
    EXPECT_EQ(sem_ds.sem_perm.key, 0x9ABC);
    EXPECT_EQ(sem_ds.sem_perm.mode, 0660u);
    EXPECT_EQ(sem_ds.sem_perm.seq, u16{9});
    EXPECT_EQ(sem_ds.sem_otime, 55);
    EXPECT_EQ(sem_ds.sem_ctime, 66);
    EXPECT_EQ(sem_ds.sem_nsems, 4u);
    EXPECT_EQ(sem_ds.unused1, 0u);
    EXPECT_EQ(sem_ds.unused2, 0u);
}

void TestPosixMqAttrAndNonblockToggle()
{
    // Exact Linux x86_64 struct mq_attr (64 bytes).
    EXPECT_EQ(sizeof(LinuxMqAttr), 64u);
    EXPECT_EQ(offsetof(LinuxMqAttr, mq_flags), 0u);
    EXPECT_EQ(offsetof(LinuxMqAttr, mq_maxmsg), 8u);
    EXPECT_EQ(offsetof(LinuxMqAttr, mq_msgsize), 16u);
    EXPECT_EQ(offsetof(LinuxMqAttr, mq_curmsgs), 24u);
    EXPECT_EQ(offsetof(LinuxMqAttr, reserved), 32u);

    // Only 0 and O_NONBLOCK (0x800) are valid in mq_getsetattr(new->mq_flags).
    EXPECT_TRUE(LinuxMqValidateSetAttrFlags(0));
    EXPECT_TRUE(LinuxMqValidateSetAttrFlags(static_cast<i64>(kLinuxONonblock)));
    EXPECT_FALSE(LinuxMqValidateSetAttrFlags(-1));
    EXPECT_FALSE(LinuxMqValidateSetAttrFlags(1));
    EXPECT_FALSE(LinuxMqValidateSetAttrFlags(0x801));
    EXPECT_FALSE(LinuxMqValidateSetAttrFlags(0x80000));

    // Toggle O_NONBLOCK on and off while preserving unrelated OFD flags.
    constexpr u32 kInitialOfd = 0x2u /* O_RDWR */ | 0x400u /* O_APPEND */;
    const u32 with_nb = LinuxMqApplyNonblockFlag(kInitialOfd, static_cast<i64>(kLinuxONonblock));
    EXPECT_EQ(with_nb, kInitialOfd | kLinuxONonblock);

    LinuxMqAttr attr{};
    LinuxFillMqAttr(&attr, with_nb, 16u, 1024u, 3u);
    EXPECT_EQ(attr.mq_flags, static_cast<i64>(kLinuxONonblock));
    EXPECT_EQ(attr.mq_maxmsg, 16);
    EXPECT_EQ(attr.mq_msgsize, 1024);
    EXPECT_EQ(attr.mq_curmsgs, 3);
    EXPECT_EQ(attr.reserved[0], 0);
    EXPECT_EQ(attr.reserved[3], 0);

    const u32 cleared_nb = LinuxMqApplyNonblockFlag(with_nb, 0);
    EXPECT_EQ(cleared_nb, kInitialOfd);
    LinuxFillMqAttr(&attr, cleared_nb, 16u, 1024u, 0u);
    EXPECT_EQ(attr.mq_flags, 0);
    EXPECT_EQ(attr.mq_curmsgs, 0);
}

void TestSiginfoAndUcontextAbiAndRoundTrip()
{
    // Exact Linux x86_64 siginfo_t (128 bytes).
    EXPECT_EQ(sizeof(LinuxSiginfoT), 128u);
    EXPECT_EQ(offsetof(LinuxSiginfoT, si_signo), 0u);
    EXPECT_EQ(offsetof(LinuxSiginfoT, si_errno), 4u);
    EXPECT_EQ(offsetof(LinuxSiginfoT, si_code), 8u);
    EXPECT_EQ(offsetof(LinuxSiginfoT, fields), 16u);
    EXPECT_EQ(offsetof(LinuxSiginfoKillFields, si_pid), 0u);
    EXPECT_EQ(offsetof(LinuxSiginfoKillFields, si_uid), 4u);
    EXPECT_EQ(offsetof(LinuxSiginfoFaultFields, si_addr), 0u);

    // Exact Linux x86_64 stack_t (24 bytes).
    EXPECT_EQ(sizeof(LinuxStackT), 24u);
    EXPECT_EQ(offsetof(LinuxStackT, ss_sp), 0u);
    EXPECT_EQ(offsetof(LinuxStackT, ss_flags), 8u);
    EXPECT_EQ(offsetof(LinuxStackT, ss_size), 16u);

    // Exact Linux x86_64 mcontext_t (256 bytes) & ucontext_t (424 bytes).
    EXPECT_EQ(sizeof(LinuxMcontextT), 256u);
    EXPECT_EQ(offsetof(LinuxMcontextT, r8), 0u);
    EXPECT_EQ(offsetof(LinuxMcontextT, r15), 56u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rdi), 64u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rsi), 72u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rbp), 80u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rbx), 88u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rdx), 96u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rax), 104u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rcx), 112u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rsp), 120u);
    EXPECT_EQ(offsetof(LinuxMcontextT, rip), 128u);
    EXPECT_EQ(offsetof(LinuxMcontextT, eflags), 136u);
    EXPECT_EQ(offsetof(LinuxMcontextT, cs), 144u);
    EXPECT_EQ(offsetof(LinuxMcontextT, err), 152u);
    EXPECT_EQ(offsetof(LinuxMcontextT, trapno), 160u);
    EXPECT_EQ(offsetof(LinuxMcontextT, oldmask), 168u);
    EXPECT_EQ(offsetof(LinuxMcontextT, cr2), 176u);
    EXPECT_EQ(offsetof(LinuxMcontextT, fpstate), 184u);

    EXPECT_EQ(sizeof(LinuxUcontextT), 424u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_flags), 0u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_link), 8u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_stack), 16u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_mcontext), 40u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_sigmask), 296u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_mcontext) + offsetof(LinuxMcontextT, rsp), 160u);
    EXPECT_EQ(offsetof(LinuxUcontextT, uc_mcontext) + offsetof(LinuxMcontextT, rip), 168u);

    // User signal populates si_pid / si_uid.
    LinuxSiginfoT si{};
    LinuxFillSiginfo(&si, 10u /* SIGUSR1 */, 0, kLinuxSiUser, 777, 1000u, 0ULL);
    EXPECT_EQ(si.si_signo, 10);
    EXPECT_EQ(si.si_errno, 0);
    EXPECT_EQ(si.si_code, kLinuxSiUser);
    EXPECT_EQ(si.fields.kill.si_pid, 777);
    EXPECT_EQ(si.fields.kill.si_uid, 1000u);

    // Fault signal populates si_addr.
    LinuxFillSiginfo(&si, 11u /* SIGSEGV */, 0, 1 /* SEGV_MAPERR */, 0, 0u, 0x0000123456789000ULL);
    EXPECT_EQ(si.si_signo, 11);
    EXPECT_EQ(si.si_code, 1);
    EXPECT_EQ(si.fields.sigfault.si_addr, 0x0000123456789000ULL);

    // ucontext_t fill -> handler mutation -> extract round-trip.
    LinuxSignalRegs in_regs{};
    in_regs.r8 = 0x108u;
    in_regs.r9 = 0x109u;
    in_regs.r10 = 0x110u;
    in_regs.r11 = 0x111u;
    in_regs.r12 = 0x112u;
    in_regs.r13 = 0x113u;
    in_regs.r14 = 0x114u;
    in_regs.r15 = 0x115u;
    in_regs.rdi = 0x201u;
    in_regs.rsi = 0x202u;
    in_regs.rbp = 0x203u;
    in_regs.rbx = 0x204u;
    in_regs.rdx = 0x205u;
    in_regs.rax = 0x206u;
    in_regs.rcx = 0x207u;
    in_regs.rsp = 0x00007FFFFFFFE800ULL;
    in_regs.rip = 0x0000000000401234ULL;
    in_regs.rflags = 0x246u;
    in_regs.cs = 0x2Bu;
    in_regs.ss = 0x23u;

    LinuxStackT st{};
    st.ss_sp = 0x0000700000100000ULL;
    st.ss_flags = kLinuxSsOnstack;
    st.ss_size = 8192ULL;

    LinuxUcontextT uc{};
    LinuxFillUcontext(&uc, in_regs, st, 0x12345ULL, 0x0ULL);
    EXPECT_EQ(uc.uc_stack.ss_sp, st.ss_sp);
    EXPECT_EQ(uc.uc_stack.ss_flags, kLinuxSsOnstack);
    EXPECT_EQ(uc.uc_stack.ss_size, st.ss_size);
    EXPECT_EQ(uc.uc_mcontext.rip, in_regs.rip);
    EXPECT_EQ(uc.uc_mcontext.rsp, in_regs.rsp);
    EXPECT_EQ(uc.uc_mcontext.rax, in_regs.rax);
    EXPECT_EQ(uc.uc_mcontext.r15, in_regs.r15);
    EXPECT_EQ(uc.uc_mcontext.cs, u16{0x2B});
    EXPECT_EQ(uc.uc_mcontext.ss, u16{0x23});
    EXPECT_EQ(uc.uc_sigmask, 0x12345ULL);

    // Simulate SA_SIGINFO handler editing RIP, RAX, and sigmask inside ucontext_t.
    uc.uc_mcontext.rip = 0x0000000000405678ULL;
    uc.uc_mcontext.rax = 0xCAFEBABEULL;
    uc.uc_sigmask = 0xABCDEULL;

    LinuxSignalRegs out_regs{};
    u64 out_mask = 0;
    LinuxExtractUcontextRegs(uc, &out_regs, &out_mask);
    EXPECT_EQ(out_regs.rip, 0x0000000000405678ULL);
    EXPECT_EQ(out_regs.rax, 0xCAFEBABEULL);
    EXPECT_EQ(out_regs.rsp, in_regs.rsp);
    EXPECT_EQ(out_regs.r8, in_regs.r8);
    EXPECT_EQ(out_regs.r15, in_regs.r15);
    EXPECT_EQ(out_mask, 0xABCDEULL);
}

void TestSigaltstackAndSaOnstackDelivery()
{
    constexpr u64 kNormalRsp = 0x00007FFFFFFFE000ULL;
    constexpr u64 kAltBase = 0x0000700000200000ULL;
    constexpr u64 kAltSize = 8192ULL;
    constexpr u64 kFrameSize = 752ULL;

    LinuxStackT state{};
    state.ss_flags = kLinuxSsDisable;

    // Query initial disabled state.
    LinuxStackT old_ss{};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, nullptr, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_flags, kLinuxSsDisable);
    EXPECT_EQ(old_ss.ss_sp, 0u);
    EXPECT_EQ(old_ss.ss_size, 0u);

    // Reject undersized stack (< MINSIGSTKSZ = 2048).
    LinuxStackT too_small{kAltBase, 0, 0, kLinuxMinSigStkSz - 1ULL};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &too_small, nullptr), -12); // -ENOMEM

    // Reject invalid flags (SS_ONSTACK or unknown bits).
    LinuxStackT bad_flags{kAltBase, kLinuxSsOnstack, 0, kAltSize};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &bad_flags, nullptr), -22); // -EINVAL
    LinuxStackT bad_flags2{kAltBase, 0x10, 0, kAltSize};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &bad_flags2, nullptr), -22);

    // Reject null, non-canonical, or kernel-crossing altstack range.
    LinuxStackT null_sp{0, 0, 0, kAltSize};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &null_sp, nullptr), -22);
    LinuxStackT non_canon{kLinuxUserHalfLimit, 0, 0, kAltSize};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &non_canon, nullptr), -22);
    LinuxStackT crosses_top{kLinuxUserHalfLimit - 4096ULL, 0, 0, 8192ULL};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &crosses_top, nullptr), -22);

    // Install valid altstack.
    LinuxStackT valid_ss{kAltBase, 0, 0, kAltSize};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &valid_ss, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_flags, kLinuxSsDisable);
    EXPECT_EQ(state.ss_sp, kAltBase);
    EXPECT_EQ(state.ss_size, kAltSize);
    EXPECT_EQ(state.ss_flags, 0);

    // Delivery WITHOUT SA_ONSTACK stays on normal stack (skipping 128B red zone).
    LinuxSignalDeliveryLayout layout{};
    EXPECT_TRUE(LinuxResolveSignalDeliveryStack(kNormalRsp, kLinuxSaSiginfoFlag, state, kFrameSize, &layout));
    EXPECT_FALSE(layout.used_altstack);
    EXPECT_EQ(layout.frame_va % 16ULL, 0u);
    EXPECT_EQ(layout.retaddr_va, layout.frame_va - 8ULL);
    EXPECT_TRUE(layout.frame_va + kFrameSize <= kNormalRsp - kLinuxSignalRedZone);
    EXPECT_EQ(layout.uc_stack.ss_flags, 0);
    EXPECT_EQ(layout.uc_stack.ss_sp, kAltBase);
    EXPECT_EQ(layout.uc_stack.ss_size, kAltSize);

    // Delivery WITH SA_ONSTACK switches to top of altstack (16-byte aligned) and marks SS_ONSTACK.
    EXPECT_TRUE(LinuxResolveSignalDeliveryStack(kNormalRsp, kLinuxSaSiginfoFlag | kLinuxSaOnstackFlag, state,
                                                kFrameSize, &layout));
    EXPECT_TRUE(layout.used_altstack);
    EXPECT_EQ(layout.frame_va % 16ULL, 0u);
    EXPECT_EQ(layout.retaddr_va, layout.frame_va - 8ULL);
    EXPECT_TRUE(layout.retaddr_va >= kAltBase);
    EXPECT_TRUE(layout.frame_va + kFrameSize <= kAltBase + kAltSize);
    EXPECT_EQ(layout.uc_stack.ss_flags, kLinuxSsOnstack);

    // Nested signal delivery while already executing on the altstack must NOT reset RSP to top.
    const u64 active_alt_rsp = layout.retaddr_va - 128ULL;
    EXPECT_TRUE(LinuxIsOnAltstack(state, active_alt_rsp));
    LinuxSignalDeliveryLayout nested{};
    EXPECT_TRUE(LinuxResolveSignalDeliveryStack(active_alt_rsp, kLinuxSaSiginfoFlag | kLinuxSaOnstackFlag, state,
                                                kFrameSize, &nested));
    EXPECT_FALSE(nested.used_altstack);
    EXPECT_EQ(nested.frame_va % 16ULL, 0u);
    EXPECT_TRUE(nested.frame_va + kFrameSize <= active_alt_rsp - kLinuxSignalRedZone);
    EXPECT_EQ(nested.uc_stack.ss_flags, kLinuxSsOnstack);

    // sigaltstack(2) while currently executing on the altstack reports SS_ONSTACK and rejects edits with -EPERM.
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, active_alt_rsp, nullptr, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_flags, kLinuxSsOnstack);
    LinuxStackT disable_ss{0, kLinuxSsDisable, 0, 0};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, active_alt_rsp, &disable_ss, nullptr), -1); // -EPERM

    // Once back off the altstack, disabling succeeds and delivery uses normal stack with uc_stack = SS_DISABLE.
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &disable_ss, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_sp, kAltBase);
    EXPECT_EQ(old_ss.ss_flags, 0);
    EXPECT_EQ(state.ss_flags, kLinuxSsDisable);
    EXPECT_TRUE(LinuxResolveSignalDeliveryStack(kNormalRsp, kLinuxSaOnstackFlag, state, kFrameSize, &layout));
    EXPECT_FALSE(layout.used_altstack);
    EXPECT_EQ(layout.uc_stack.ss_flags, kLinuxSsDisable);

    // Non-canonical or underflowing caller_rsp is rejected.
    EXPECT_FALSE(LinuxResolveSignalDeliveryStack(kLinuxUserHalfLimit, 0, state, kFrameSize, &layout));
    EXPECT_FALSE(LinuxResolveSignalDeliveryStack(256ULL, 0, state, kFrameSize, &layout));
}

void TestMsealValidationCoalescingAndEnforcement()
{
    // Input validation.
    u64 aligned = 999ULL;
    EXPECT_EQ(LinuxMsealValidateRange(0x400000ULL, 4096ULL, 1ULL, &aligned), -22); // flags != 0
    EXPECT_EQ(LinuxMsealValidateRange(0x400001ULL, 4096ULL, 0ULL, &aligned), -22); // unaligned start
    EXPECT_EQ(LinuxMsealValidateRange(0ULL, 0ULL, 0ULL, &aligned), 0);             // len == 0 no-op
    EXPECT_EQ(aligned, 0u);
    EXPECT_EQ(LinuxMsealValidateRange(0x400000ULL, ~u64{0}, 0ULL, &aligned), -22); // len overflow
    EXPECT_EQ(LinuxMsealValidateRange(0x400000ULL, ~u64{0} - 16ULL, 0ULL, &aligned), -22);
    EXPECT_EQ(LinuxMsealValidateRange(0ULL, 4096ULL, 0ULL, &aligned), -12); // null range
    EXPECT_EQ(LinuxMsealValidateRange(kLinuxUserHalfLimit, 4096ULL, 0ULL, &aligned), -12);
    EXPECT_EQ(LinuxMsealValidateRange(kLinuxUserHalfLimit - 4096ULL, 8192ULL, 0ULL, &aligned), -12);

    // Page round-up on non-page-multiple len.
    EXPECT_EQ(LinuxMsealValidateRange(0x400000ULL, 1ULL, 0ULL, &aligned), 0);
    EXPECT_EQ(aligned, 4096ULL);
    EXPECT_EQ(LinuxMsealValidateRange(0x400000ULL, 4097ULL, 0ULL, &aligned), 0);
    EXPECT_EQ(aligned, 8192ULL);

    // Per-PID record, overlap detection, and PID isolation.
    LinuxMsealTable table{};
    EXPECT_EQ(LinuxMsealRecordRange(&table, 10u, 0x100000ULL, 8192ULL), 0); // [0x100000, 0x102000)

    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x100000ULL, 4096ULL));  // exact start
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x101000ULL, 4096ULL));  // second page
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x0FF000ULL, 8192ULL));  // prefix overlap
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x101800ULL, 4096ULL));  // unaligned suffix overlap
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x0FE000ULL, 32768ULL)); // enclosing
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 10u, 0x0FF000ULL, 4096ULL)); // adjacent below
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 10u, 0x102000ULL, 4096ULL)); // adjacent above
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 10u, 0x100000ULL, 0ULL));    // zero len
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 20u, 0x100000ULL, 8192ULL)); // different PID

    // Idempotent re-seal of subrange succeeds without allocating another slot.
    EXPECT_EQ(LinuxMsealRecordRange(&table, 10u, 0x100000ULL, 4096ULL), 0);

    // Out-of-order adjacent range coalescing collapses cleanly into one contiguous entry.
    LinuxMsealTable coalesce_tbl{};
    EXPECT_EQ(LinuxMsealRecordRange(&coalesce_tbl, 1u, 0x10000ULL, 4096ULL), 0);
    EXPECT_EQ(LinuxMsealRecordRange(&coalesce_tbl, 1u, 0x13000ULL, 4096ULL), 0);
    EXPECT_EQ(LinuxMsealRecordRange(&coalesce_tbl, 1u, 0x11000ULL, 4096ULL), 0);
    EXPECT_EQ(LinuxMsealRecordRange(&coalesce_tbl, 1u, 0x12000ULL, 4096ULL), 0);
    u32 live_slots = 0;
    u64 merged_start = 0;
    u64 merged_end = 0;
    for (u32 i = 0; i < kLinuxMsealTableCap; ++i)
    {
        if (coalesce_tbl.entries[i].in_use)
        {
            ++live_slots;
            merged_start = coalesce_tbl.entries[i].start;
            merged_end = coalesce_tbl.entries[i].end;
        }
    }
    EXPECT_EQ(live_slots, 1u);
    EXPECT_EQ(merged_start, 0x10000ULL);
    EXPECT_EQ(merged_end, 0x14000ULL);

    // Per-PID cap (kLinuxMsealPerPidCap = 32 disjoint ranges); 33rd fails with -ENOMEM.
    LinuxMsealTable cap_tbl{};
    for (u32 i = 0; i < kLinuxMsealPerPidCap; ++i)
    {
        const u64 base = 0x200000ULL + static_cast<u64>(i) * 0x4000ULL; // 16 KiB stride -> disjoint 4 KiB pages
        EXPECT_EQ(LinuxMsealRecordRange(&cap_tbl, 50u, base, 4096ULL), 0);
    }
    EXPECT_EQ(LinuxMsealRecordRange(&cap_tbl, 50u, 0x900000ULL, 4096ULL), -12); // -ENOMEM
    // Other PID can still seal while PID 50 is at its per-PID cap.
    EXPECT_EQ(LinuxMsealRecordRange(&cap_tbl, 51u, 0x900000ULL, 4096ULL), 0);

    // Clearing PID 50 frees its entries without affecting PID 51.
    LinuxMsealClearProcess(&cap_tbl, 50u);
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&cap_tbl, 50u, 0x200000ULL, 4096ULL));
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&cap_tbl, 51u, 0x900000ULL, 4096ULL));
    EXPECT_EQ(LinuxMsealRecordRange(&cap_tbl, 50u, 0x900000ULL, 4096ULL), 0);
}

} // namespace

int main()
{
    TestSysvIpcAbiLayoutsAndRoundTrips();
    TestPosixMqAttrAndNonblockToggle();
    TestSiginfoAndUcontextAbiAndRoundTrip();
    TestSigaltstackAndSaOnstackDelivery();
    TestMsealValidationCoalescingAndEnforcement();
    return duetos_host_test::finish_main("linux_ipc_signal_depth_wave25");
}
