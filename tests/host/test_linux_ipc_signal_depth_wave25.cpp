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
#include "proc/linux_sigqueue.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/signal_source_rules.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>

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

void TestSigaltstackAutodisarmReportAndOverflow()
{
    constexpr u64 kNormalRsp = 0x00007FFFFFFFE000ULL;
    constexpr u64 kAltBase = 0x0000700000200000ULL;
    constexpr u64 kAltSize = 4096ULL;
    constexpr u64 kFrameSize = 752ULL;
    const i32 autodisarm = static_cast<i32>(kLinuxSsAutodisarm);

    // Old ss_flags carry the stored SS_AUTODISARM (Linux: sas_ss_flags | flags).
    LinuxStackT state{0, kLinuxSsDisable, 0, 0};
    LinuxStackT armed{kAltBase, autodisarm, 0, kAltSize};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, &armed, nullptr), 0);
    LinuxStackT old_ss{};
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kNormalRsp, nullptr, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_flags, autodisarm);
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&state, kAltBase + 2048ULL, nullptr, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_flags, kLinuxSsOnstack | autodisarm);
    // SS_DISABLE | SS_AUTODISARM is stored and reported back verbatim.
    LinuxStackT disable_ad{0, kLinuxSsDisable | autodisarm, 0, 0};
    LinuxStackT scratch = state;
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&scratch, kNormalRsp, &disable_ad, nullptr), 0);
    EXPECT_EQ(LinuxSigaltstackValidateAndUpdate(&scratch, kNormalRsp, nullptr, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_flags, kLinuxSsDisable | autodisarm);

    // The saved uc_stack carries SS_AUTODISARM so rt_sigreturn can re-arm.
    LinuxSignalDeliveryLayout layout{};
    EXPECT_TRUE(LinuxResolveSignalDeliveryStack(kNormalRsp, kLinuxSaOnstackFlag, state, kFrameSize, &layout));
    EXPECT_TRUE(layout.used_altstack);
    EXPECT_FALSE(layout.altstack_overflow);
    EXPECT_EQ(layout.uc_stack.ss_flags, kLinuxSsOnstack | autodisarm);

    // Nested delivery near the bottom of the altstack would run below ss_sp:
    // Linux forces SIGSEGV instead of writing past the altstack.
    const u64 deep_rsp = kAltBase + 512ULL;
    EXPECT_TRUE(LinuxIsOnAltstack(state, deep_rsp));
    EXPECT_FALSE(LinuxResolveSignalDeliveryStack(deep_rsp, kLinuxSaOnstackFlag, state, kFrameSize, &layout));
    EXPECT_TRUE(layout.altstack_overflow);
    // Same without SA_ONSTACK: the overflow check keys on "already on altstack".
    EXPECT_FALSE(LinuxResolveSignalDeliveryStack(deep_rsp, 0, state, kFrameSize, &layout));
    EXPECT_TRUE(layout.altstack_overflow);
    // A nested frame that still fits stays on the altstack.
    EXPECT_TRUE(
        LinuxResolveSignalDeliveryStack(kAltBase + kAltSize - 64ULL, kLinuxSaOnstackFlag, state, kFrameSize, &layout));
    EXPECT_FALSE(layout.altstack_overflow);
    EXPECT_TRUE(layout.retaddr_va >= kAltBase);

    // Entering an altstack that cannot hold the frame also forces SIGSEGV.
    LinuxStackT small{kAltBase, 0, 0, kLinuxMinSigStkSz};
    EXPECT_FALSE(LinuxResolveSignalDeliveryStack(kNormalRsp, kLinuxSaOnstackFlag, small, 4096ULL, &layout));
    EXPECT_TRUE(layout.altstack_overflow);

    // A plain bad caller RSP off the altstack is a deferral, not an overflow.
    EXPECT_FALSE(LinuxResolveSignalDeliveryStack(256ULL, 0, state, kFrameSize, &layout));
    EXPECT_FALSE(layout.altstack_overflow);
}

u32 CountAltSlots(const LinuxAltStackTable& t)
{
    u32 n = 0;
    for (u32 i = 0; i < kLinuxAltStackTableCap; ++i)
    {
        if (t.slots[i].in_use)
            ++n;
    }
    return n;
}

void TestAltstackTableForkDisarmAndEviction()
{
    static LinuxAltStackTable t{};
    t = LinuxAltStackTable{};
    constexpr u64 kNormalRsp = 0x00007FFFFFFFE000ULL;
    constexpr u64 kAltBase = 0x0000700000200000ULL;
    constexpr u64 kAltSize = 8192ULL;
    constexpr u64 kParent = 100;
    constexpr u64 kChild = 200;
    const i32 autodisarm = static_cast<i32>(kLinuxSsAutodisarm);

    // Parent thread installs an altstack; fork copies it to the child's
    // inherited (tid 0) entry.
    LinuxStackT ss{kAltBase, 0, 0, kAltSize};
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kParent, 7, kNormalRsp, &ss, nullptr), 0);
    EXPECT_TRUE(LinuxAltStackInheritForFork(&t, kParent, 7, kChild));
    EXPECT_EQ(LinuxAltStackLookup(&t, kChild, 9).ss_sp, kAltBase);
    EXPECT_EQ(LinuxAltStackCountPid(&t, kChild), 1u);

    // A thread with no own slot reports the inherited stack in old_ss.
    LinuxStackT old_ss{};
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kChild, 9, kNormalRsp, nullptr, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_sp, kAltBase);
    EXPECT_EQ(old_ss.ss_size, kAltSize);
    EXPECT_EQ(old_ss.ss_flags, 0);

    // The on-altstack EPERM check runs against the inherited stack and
    // allocates nothing.
    LinuxStackT other{kAltBase + 0x10000ULL, 0, 0, kAltSize};
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kChild, 11, kAltBase + 4096ULL, &other, &old_ss), -1);
    EXPECT_EQ(old_ss.ss_flags, kLinuxSsOnstack);
    EXPECT_EQ(LinuxAltStackCountPid(&t, kChild), 1u);
    // Validation failures allocate nothing either.
    LinuxStackT tiny{kAltBase, 0, 0, 16ULL};
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kChild, 11, kNormalRsp, &tiny, nullptr), -12);
    EXPECT_EQ(LinuxAltStackCountPid(&t, kChild), 1u);

    // SS_DISABLE in one child thread is per-thread: a disabled marker shadows
    // the inherited entry for that thread only.
    LinuxStackT disable{0, kLinuxSsDisable, 0, 0};
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kChild, 9, kNormalRsp, &disable, &old_ss), 0);
    EXPECT_EQ(old_ss.ss_sp, kAltBase);
    EXPECT_FALSE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 9)));
    EXPECT_TRUE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 10)));
    EXPECT_EQ(LinuxAltStackCountPid(&t, kChild), 2u);

    // Without an inherited entry, SS_DISABLE frees the thread's slot.
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kParent, 7, kNormalRsp, &disable, nullptr), 0);
    EXPECT_EQ(LinuxAltStackCountPid(&t, kParent), 0u);

    // Thread exit frees only that thread's slot.
    LinuxAltStackReleaseThread(&t, kChild, 9);
    EXPECT_TRUE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 9)));
    EXPECT_EQ(LinuxAltStackCountPid(&t, kChild), 1u);
    LinuxAltStackReleaseThread(&t, kChild, 0); // never the inherited entry
    EXPECT_EQ(LinuxAltStackCountPid(&t, kChild), 1u);

    // SS_AUTODISARM delivery disarms only the delivering thread, and
    // rt_sigreturn re-arms it from the saved uc_stack.
    LinuxStackT armed{kAltBase + 0x20000ULL, autodisarm, 0, kAltSize};
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kChild, 12, kNormalRsp, &armed, nullptr), 0);
    LinuxAltStackDisarm(&t, kChild, 12);
    EXPECT_FALSE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 12)));
    EXPECT_TRUE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 13)));
    LinuxStackT saved{armed.ss_sp, kLinuxSsOnstack | autodisarm, 0, kAltSize};
    LinuxAltStackRestoreOnSigreturn(&t, kChild, 12, armed.ss_sp + 4096ULL, saved);
    const LinuxStackT rearmed = LinuxAltStackLookup(&t, kChild, 12);
    EXPECT_EQ(rearmed.ss_sp, armed.ss_sp);
    EXPECT_EQ(rearmed.ss_flags, autodisarm);
    // A saved uc_stack without SS_AUTODISARM leaves the state alone.
    LinuxAltStackDisarm(&t, kChild, 12);
    LinuxStackT plain{armed.ss_sp, kLinuxSsOnstack, 0, kAltSize};
    LinuxAltStackRestoreOnSigreturn(&t, kChild, 12, kNormalRsp, plain);
    EXPECT_FALSE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 12)));
    // A thread using the inherited entry gets a per-thread disabled marker.
    LinuxAltStackDisarm(&t, kChild, 14);
    EXPECT_FALSE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 14)));
    EXPECT_TRUE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, kChild, 15)));

    // Rollback of a committed update restores the thread's own slot exactly.
    const LinuxAltStackOwnSnapshot snap = LinuxAltStackSnapshotOwn(&t, kChild, 16);
    EXPECT_FALSE(snap.had_slot);
    EXPECT_EQ(LinuxAltStackSigaltstack(&t, kChild, 16, kNormalRsp, &other, nullptr), 0);
    LinuxAltStackRestoreOwn(&t, kChild, 16, snap);
    EXPECT_EQ(LinuxAltStackFindIndex(&t, kChild, 16), kLinuxAltStackTableCap);

    // Exhaustion: four processes, each at its per-pid cap with an enabled
    // inherited entry plus live disabled markers, fill the table.
    t = LinuxAltStackTable{};
    const u32 procs = kLinuxAltStackTableCap / kLinuxAltStackPerPidCap;
    for (u32 pi = 0; pi < procs; ++pi)
    {
        const u64 pid = 1000u + pi;
        LinuxAltStackSlot* inh = LinuxAltStackFindOrAlloc(&t, pid, 0);
        EXPECT_TRUE(inh != nullptr);
        if (inh != nullptr)
            inh->ss = ss;
        for (u64 tid = 1; tid < kLinuxAltStackPerPidCap; ++tid)
            LinuxAltStackDisarm(&t, pid, tid);
        EXPECT_EQ(LinuxAltStackCountPid(&t, pid), kLinuxAltStackPerPidCap);
    }
    EXPECT_EQ(CountAltSlots(t), kLinuxAltStackTableCap);
    // Per-pid cap: no further slot for pid 1000.
    EXPECT_TRUE(LinuxAltStackFindOrAlloc(&t, 1000u, 500u) == nullptr);
    // Full table: another process gets nothing and evicts nobody.
    EXPECT_TRUE(LinuxAltStackFindOrAlloc(&t, 2000u, 5u) == nullptr);
    EXPECT_FALSE(LinuxAltStackInheritForFork(&t, 1000u, 500u, 2000u));
    EXPECT_FALSE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, 1000u, 3u)));
    EXPECT_TRUE(LinuxAltStackIsEnabled(LinuxAltStackLookup(&t, 1000u, 500u)));
    EXPECT_EQ(CountAltSlots(t), kLinuxAltStackTableCap);
    // Freeing a slot lets the other process allocate.
    LinuxAltStackReleaseThread(&t, 1000u, 3u);
    EXPECT_TRUE(LinuxAltStackFindOrAlloc(&t, 2000u, 5u) != nullptr);

    // Only a redundant slot of the SAME pid is recycled at the per-pid cap.
    t = LinuxAltStackTable{};
    for (u64 tid = 1; tid <= kLinuxAltStackPerPidCap; ++tid)
        EXPECT_EQ(LinuxAltStackSigaltstack(&t, 3000u, tid, kNormalRsp, &ss, nullptr), 0);
    EXPECT_TRUE(LinuxAltStackFindOrAlloc(&t, 3000u, 99u) == nullptr);
    const u32 stale = LinuxAltStackFindIndex(&t, 3000u, 4u);
    t.slots[stale].ss = LinuxAltStackDisabled(); // redundant: nothing to shadow
    LinuxAltStackSlot* recycled = LinuxAltStackFindOrAlloc(&t, 3000u, 99u);
    EXPECT_TRUE(recycled == &t.slots[stale]);
    EXPECT_EQ(LinuxAltStackCountPid(&t, 3000u), kLinuxAltStackPerPidCap);

    LinuxAltStackClearProcess(&t, 3000u);
    EXPECT_EQ(CountAltSlots(t), 0u);
}

void TestMsealForkCopyAndFailClosedOverflow()
{
    static LinuxMsealTable table{};
    table = LinuxMsealTable{};
    EXPECT_EQ(LinuxMsealRecordRange(&table, 10u, 0x100000ULL, 8192ULL), 0);
    EXPECT_EQ(LinuxMsealRecordRange(&table, 10u, 0x400000ULL, 4096ULL), 0);

    // Overflowing queries fail closed for a process with seals ...
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x1000ULL, ~u64{0}));
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0xFFFFFFFFFFFFF000ULL, 0x2000ULL));
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0xFFFFFFFFFFFFF800ULL, 0x7FFULL + 0x800ULL));
    // ... and stay false for a process with none.
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 11u, 0x1000ULL, ~u64{0}));

    // fork copies every sealed range to the child; the parent keeps its own.
    EXPECT_EQ(LinuxMsealCopyProcess(&table, 10u, 20u), 0);
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 20u, 0x101000ULL, 4096ULL));
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 20u, 0x400000ULL, 4096ULL));
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 20u, 0x200000ULL, 4096ULL));
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x100000ULL, 4096ULL));
    // Releasing the child leaves the parent sealed.
    LinuxMsealClearProcess(&table, 20u);
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x400000ULL, 4096ULL));

    // Bad pids and the no-seal case.
    EXPECT_EQ(LinuxMsealCopyProcess(&table, 10u, 10u), -22);
    EXPECT_EQ(LinuxMsealCopyProcess(&table, 0u, 20u), -22);
    EXPECT_EQ(LinuxMsealCopyProcess(&table, 30u, 31u), 0);
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 31u, 0x100000ULL, 4096ULL));

    // Not enough free rows: ENOMEM, all-or-nothing (no child rows, parent intact).
    u32 used = 2;
    u64 filler_pid = 500u;
    u32 filler_in_pid = 0;
    u64 filler_base = 0x10000000ULL;
    while (used < kLinuxMsealTableCap - 1u)
    {
        EXPECT_EQ(LinuxMsealRecordRange(&table, filler_pid, filler_base, 4096ULL), 0);
        filler_base += 0x4000ULL;
        ++used;
        if (++filler_in_pid == kLinuxMsealPerPidCap)
        {
            filler_in_pid = 0;
            ++filler_pid;
        }
    }
    EXPECT_EQ(LinuxMsealCopyProcess(&table, 10u, 20u), -12);
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 20u, 0x100000ULL, 4096ULL));
    EXPECT_FALSE(LinuxMsealRangeOverlaps(&table, 20u, 0x400000ULL, 4096ULL));
    EXPECT_TRUE(LinuxMsealRangeOverlaps(&table, 10u, 0x400000ULL, 4096ULL));
}

void TestMsgsndSizeGate()
{
    EXPECT_EQ(LinuxValidateMsgsndSize(0u, 1024u, 16384u), 0);
    EXPECT_EQ(LinuxValidateMsgsndSize(1024u, 1024u, 16384u), 0);
    EXPECT_EQ(LinuxValidateMsgsndSize(1025u, 1024u, 16384u), -22); // > MSGMAX
    EXPECT_EQ(LinuxValidateMsgsndSize(512u, 1024u, 512u), 0);
    EXPECT_EQ(LinuxValidateMsgsndSize(513u, 1024u, 512u), -22); // > msg_qbytes: can never fit
    EXPECT_EQ(LinuxValidateMsgsndSize(1u, 1024u, 0u), -22);
}

void TestTimerClockAndSigeventRules()
{
    LinuxCpuClockId c{};
    EXPECT_EQ(LinuxTimerClassifyClock(0, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::Realtime);
    EXPECT_EQ(LinuxTimerClassifyClock(1, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::Monotonic);
    EXPECT_EQ(LinuxTimerClassifyClock(7, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::Boottime); // L21a: own kind (ABSTIME minus S3 sleep)
    // Upper 32 bits are ignored (clockid_t is an int).
    EXPECT_EQ(LinuxTimerClassifyClock(0xFFFFFFFF00000001ULL, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::Monotonic);
    // CPU-time clocks are timer clocks now (static and dynamic forms).
    EXPECT_EQ(LinuxTimerClassifyClock(2, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::ProcessCpu);
    EXPECT_EQ(c.which, kLinuxCpuClockSched);
    EXPECT_EQ(c.id, 0u);
    EXPECT_EQ(LinuxTimerClassifyClock(3, &c), 0);
    EXPECT_TRUE(c.kind == LinuxClockKind::ThreadCpu);
    // Raw/coarse, alarm, TAI and clock-fd (which == 3) ids stay rejected.
    const u64 rejected[] = {4, 5, 6, 8, 9, 11, 0xFFFFFFFFULL /* -1: which 3 */};
    for (u64 r : rejected)
        EXPECT_EQ(LinuxTimerClassifyClock(r, &c), -22);

    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevNone, 0), 0);
    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevSignal, 10), 0);
    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevThread, 34), 0);
    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevThreadId, 64), 0);
    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevSignal, 0), -22);
    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevSignal, 65), -22);
    EXPECT_EQ(LinuxTimerValidateNotify(kLinuxSigevSignal, -1), -22);
    EXPECT_EQ(LinuxTimerValidateNotify(3, 10), -22);

    // Absolute wall-clock deadline -> monotonic.
    EXPECT_EQ(LinuxTimerAbsRealtimeToMono(1'700'000'005'000'000'000ULL, 1'700'000'000'000'000'000ULL, 1000ULL),
              5'000'001'000ULL);
    EXPECT_EQ(LinuxTimerAbsRealtimeToMono(5ULL, 10ULL, 77ULL), 77ULL); // past: fire now
    EXPECT_EQ(LinuxTimerAbsRealtimeToMono(5ULL, 10ULL, 0ULL), 1ULL);   // never 0 (= disarmed)
    EXPECT_EQ(LinuxTimerAbsRealtimeToMono(~0ULL, 0ULL, 10ULL), ~0ULL); // saturates
    // clock_settime stepping the wall clock 3 s forward pulls an absolute
    // deadline 3 s earlier on the monotonic axis.
    EXPECT_EQ(LinuxTimerRealtimeRearm(110ULL, 103ULL, 50ULL), 57ULL);
    EXPECT_EQ(LinuxTimerRealtimeRearm(110ULL, 200ULL, 50ULL), 50ULL); // stepped past: fire now
}

void TestCpuClockEncoding()
{
    // Round-trip of the dynamic clockid encoding (MAKE_PROCESS_CPUCLOCK).
    for (u64 id : {1ULL, 42ULL, 4096ULL})
    {
        for (u8 which : {kLinuxCpuClockProf, kLinuxCpuClockVirt, kLinuxCpuClockSched})
        {
            for (bool perthread : {false, true})
            {
                const i32 enc = LinuxMakeCpuClockId(id, perthread, which);
                EXPECT_TRUE(enc < 0);
                const LinuxCpuClockId d = LinuxDecodeCpuClock(static_cast<u64>(static_cast<u32>(enc)));
                EXPECT_TRUE(d.kind == (perthread ? LinuxClockKind::ThreadCpu : LinuxClockKind::ProcessCpu));
                EXPECT_EQ(d.which, which);
                EXPECT_EQ(d.id, id);
            }
        }
    }
    // glibc's clock_getcpuclockid(0) form: id 0 -> the caller.
    const LinuxCpuClockId self =
        LinuxDecodeCpuClock(static_cast<u64>(static_cast<u32>(LinuxMakeCpuClockId(0, false, 2))));
    EXPECT_TRUE(self.kind == LinuxClockKind::ProcessCpu);
    EXPECT_EQ(self.id, 0u);
    EXPECT_TRUE(LinuxDecodeCpuClock(0).kind == LinuxClockKind::Invalid);
    EXPECT_TRUE(LinuxDecodeCpuClock(1).kind == LinuxClockKind::Invalid);

    // VIRT = user time only; PROF and SCHED = user + system.
    EXPECT_EQ(LinuxCpuClockValueNs(kLinuxCpuClockVirt, 3, 5, 10), 30u);
    EXPECT_EQ(LinuxCpuClockValueNs(kLinuxCpuClockProf, 3, 5, 10), 80u);
    EXPECT_EQ(LinuxCpuClockValueNs(kLinuxCpuClockSched, 3, 5, 10), 80u);
    EXPECT_EQ(LinuxCpuClockValueNs(kLinuxCpuClockProf, ~0ULL / 2, ~0ULL / 2, 10), ~0ULL); // saturates
}

void TestTimerExpiryOverrun()
{
    // One-shot: fires once and disarms.
    LinuxTimerExpiry e = LinuxTimerExpire(100, 0, 150, 0, false, false);
    EXPECT_EQ(e.next_deadline, 0u);
    EXPECT_TRUE(e.raise_signal);
    EXPECT_EQ(e.overrun, 0u);
    // Periodic, 3 periods elapsed, nothing pending: one signal, 2 overruns.
    e = LinuxTimerExpire(100, 10, 125, 0, false, false);
    EXPECT_EQ(e.next_deadline, 130u);
    EXPECT_TRUE(e.raise_signal);
    EXPECT_EQ(e.overrun, 2u);
    // Previous instance still queued: no new signal, every expiry is overrun.
    e = LinuxTimerExpire(130, 10, 130, 2, true, false);
    EXPECT_TRUE(!e.raise_signal);
    EXPECT_EQ(e.overrun, 3u);
    EXPECT_EQ(e.next_deadline, 140u);
    // SIGEV_NONE: re-arms, never signals, never accumulates overrun.
    e = LinuxTimerExpire(100, 10, 155, 0, false, true);
    EXPECT_TRUE(!e.raise_signal);
    EXPECT_EQ(e.overrun, 0u);
    EXPECT_EQ(e.next_deadline, 160u);
    // Overrun caps at INT_MAX.
    e = LinuxTimerExpire(1, 1, 0x200000000ULL, 0, true, false);
    EXPECT_EQ(e.overrun, 0x7FFFFFFFu);
}

void TestSigQueueAdmissionAndOrder()
{
    using namespace duetos::core;
    LinuxSigQueue q{};
    // Standard signal: first send queues, a second while pending coalesces.
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 10, false, 100, true) == LinuxSigAdmit::Queue);
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 10, true, 100, true) == LinuxSigAdmit::Coalesced);
    // RT signals queue every instance, FIFO, with their payloads.
    for (u64 v = 1; v <= 3; ++v)
    {
        EXPECT_TRUE(LinuxSigQueueAdmit(q, 40, v > 1, 100, false) == LinuxSigAdmit::Queue);
        LinuxSigQueueEntry entry{};
        entry.info.signo = 40;
        entry.info.code = kLinuxSiQueueCode;
        entry.info.value = v;
        EXPECT_TRUE(LinuxSigQueuePush(&q, entry));
    }
    LinuxSigQueueEntry other{};
    other.info.signo = 41;
    other.target_tid = 7; // thread-directed
    EXPECT_TRUE(LinuxSigQueuePush(&q, other));
    EXPECT_EQ(LinuxSigQueueCountFor(q, 40, 0), 3u);
    EXPECT_EQ(LinuxSigQueueCountFor(q, 41, 0), 0u);
    EXPECT_EQ(LinuxSigQueueCountFor(q, 41, 7), 1u);

    LinuxSigInfo out{};
    LinuxSigTakeResult r = LinuxSigQueueTake(&q, 40, 0, &out);
    EXPECT_TRUE(r.found && r.more);
    EXPECT_EQ(out.value, 1u);
    // Delivery failed: the instance goes back to the head, so it is retaken.
    LinuxSigQueueEntry back{};
    back.info = out;
    LinuxSigQueuePushFront(&q, back);
    r = LinuxSigQueueTake(&q, 40, 0, &out);
    EXPECT_EQ(out.value, 1u);
    r = LinuxSigQueueTake(&q, 40, 0, &out);
    EXPECT_EQ(out.value, 2u);
    r = LinuxSigQueueTake(&q, 40, 0, &out);
    EXPECT_TRUE(r.found && !r.more);
    EXPECT_EQ(out.value, 3u);
    r = LinuxSigQueueTake(&q, 40, 0, &out);
    EXPECT_TRUE(!r.found);
    EXPECT_EQ(LinuxSigQueueDropThread(&q, 7), 1u);
    EXPECT_EQ(q.count, 0u);

    // RLIMIT_SIGPENDING: an rt sigqueue over the limit is -EAGAIN; kill()
    // (override) still publishes, without info once the limit is hit.
    LinuxSigQueueEntry filler{};
    filler.info.signo = 35;
    EXPECT_TRUE(LinuxSigQueuePush(&q, filler));
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 40, false, 1, false) == LinuxSigAdmit::Again);
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 40, false, 1, true) == LinuxSigAdmit::Queue);
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 10, false, 1, false) == LinuxSigAdmit::NoInfo);
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 40, false, 0, false) == LinuxSigAdmit::Again);
    // Hard capacity: override sends degrade to a bare bit.
    while (LinuxSigQueuePush(&q, filler))
    {
    }
    EXPECT_EQ(q.count, kLinuxSigQueueCap);
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 40, false, ~0ULL, true) == LinuxSigAdmit::NoInfo);
    EXPECT_TRUE(LinuxSigQueueAdmit(q, 40, false, ~0ULL, false) == LinuxSigAdmit::Again);
    // PushFront on a full queue refuses: a rollback never drops another
    // queued instance's siginfo to make room (the caller still restores the
    // pending bit, so the rolled-back signal is delivered without info).
    LinuxSigQueueEntry head{};
    head.info.signo = 50;
    LinuxSigQueuePushFront(&q, head);
    EXPECT_EQ(q.count, kLinuxSigQueueCap);
    EXPECT_EQ(q.entries[0].info.signo, 35u);
    EXPECT_EQ(LinuxSigQueueDropSigno(&q, 35), kLinuxSigQueueCap);
    EXPECT_EQ(q.count, 0u);
}

void TestThreadPendingTable()
{
    using namespace duetos::core;
    LinuxThreadSigPending table[kLinuxThreadSigPendingCap] = {};
    const u32 cap = kLinuxThreadSigPendingCap;
    EXPECT_EQ(LinuxThreadSigPendingGet(table, cap, 5), 0u);
    EXPECT_TRUE(LinuxThreadSigPendingSet(table, cap, 5, LinuxSigQueueBit(10)));
    EXPECT_TRUE(LinuxThreadSigPendingSet(table, cap, 5, LinuxSigQueueBit(12)));
    EXPECT_EQ(LinuxThreadSigPendingGet(table, cap, 5), LinuxSigQueueBit(10) | LinuxSigQueueBit(12));
    EXPECT_TRUE(LinuxThreadSigPendingClear(table, cap, 5, LinuxSigQueueBit(10)));
    EXPECT_TRUE(!LinuxThreadSigPendingClear(table, cap, 5, LinuxSigQueueBit(10)));
    EXPECT_TRUE(LinuxThreadSigPendingClear(table, cap, 5, LinuxSigQueueBit(12)));
    EXPECT_EQ(table[0].tid, 0u); // empty set frees the slot
    for (u64 tid = 1; tid <= cap; ++tid)
        EXPECT_TRUE(LinuxThreadSigPendingSet(table, cap, tid, LinuxSigQueueBit(1)));
    EXPECT_TRUE(!LinuxThreadSigPendingSet(table, cap, cap + 1, LinuxSigQueueBit(1))); // full -> process-wide
    LinuxThreadSigPendingRelease(table, cap, 3);
    EXPECT_EQ(LinuxThreadSigPendingGet(table, cap, 3), 0u);
    EXPECT_TRUE(LinuxThreadSigPendingSet(table, cap, cap + 1, LinuxSigQueueBit(1)));
    EXPECT_TRUE(!LinuxThreadSigPendingSet(table, cap, 0, LinuxSigQueueBit(1))); // tid 0 is never a thread
}

void TestQueuedSiginfoAndSignalfdLayout()
{
    LinuxSiginfoT si{};
    si.si_signo = 40;
    LinuxSiginfoApplyQueued(&si, kLinuxSiQueue, 123, 0, 0, 0xAABBCCDD11223344ULL, 0);
    EXPECT_EQ(si.si_code, kLinuxSiQueue);
    EXPECT_EQ(si.fields.kill.si_pid, 123);
    EXPECT_EQ(si.fields.kill.si_sigval, 0xAABBCCDD11223344ULL);
    // Timer: _timer {si_tid, si_overrun, si_sigval}.
    LinuxSiginfoApplyQueued(&si, kLinuxSiTimer, 4, 0, 0, 77, 9);
    EXPECT_EQ(si.fields.kill.si_pid, 4);
    EXPECT_EQ(si.fields.kill.si_uid, 9u);
    EXPECT_EQ(si.fields.kill.si_sigval, 77u);
    // SIGCHLD with CLD_EXITED carries si_status in the third slot.
    si.si_signo = static_cast<i32>(kLinuxSigchld);
    LinuxSiginfoApplyQueued(&si, kLinuxCldExited, 55, 0, 3, 0, 0);
    EXPECT_EQ(si.fields.kill.si_pid, 55);
    EXPECT_EQ(si.fields.kill.si_sigval, 3u);

    u8 rec[128];
    auto rd32 = [&](u32 off)
    {
        u32 v = 0;
        std::memcpy(&v, rec + off, sizeof(v));
        return v;
    };
    std::memset(rec, 0xEE, sizeof(rec));
    LinuxFillSignalfdSiginfo(rec, 40, true, 0, kLinuxSiQueue, 123, 0, 0, 0x0000000500000006ULL, 0);
    EXPECT_EQ(rd32(kLinuxSsiSignoOff), 40u);
    EXPECT_EQ(rd32(kLinuxSsiCodeOff), static_cast<u32>(kLinuxSiQueue));
    EXPECT_EQ(rd32(kLinuxSsiPidOff), 123u);
    EXPECT_EQ(rd32(kLinuxSsiIntOff), 6u);
    EXPECT_EQ(rd32(kLinuxSsiPtrOff), 6u);
    EXPECT_EQ(rd32(kLinuxSsiPtrOff + 4U), 5u);
    LinuxFillSignalfdSiginfo(rec, 34, true, 0, kLinuxSiTimer, 2, 0, 0, 8, 11);
    EXPECT_EQ(rd32(kLinuxSsiTidOff), 2u);
    EXPECT_EQ(rd32(kLinuxSsiOverrunOff), 11u);
    EXPECT_EQ(rd32(kLinuxSsiPidOff), 0u);
    LinuxFillSignalfdSiginfo(rec, 14, false, 0, 0, 0, 0, 0, 0, 0);
    EXPECT_EQ(rd32(kLinuxSsiCodeOff), static_cast<u32>(kLinuxSiKernel));
    EXPECT_EQ(rd32(kLinuxSsiPidOff), 0u);
}

void TestKillPidForms()
{
    u64 out = 0;
    EXPECT_TRUE(LinuxKillResolveTarget(42, 7, &out) == LinuxKillForm::Single);
    EXPECT_EQ(out, 42u);
    EXPECT_TRUE(LinuxKillResolveTarget(0, 7, &out) == LinuxKillForm::Group);
    EXPECT_EQ(out, 7u);
    EXPECT_TRUE(LinuxKillResolveTarget(-42, 7, &out) == LinuxKillForm::Group);
    EXPECT_EQ(out, 42u);
    EXPECT_TRUE(LinuxKillResolveTarget(-1, 7, &out) == LinuxKillForm::Broadcast);
    EXPECT_TRUE(LinuxKillResolveTarget(static_cast<i64>(1ULL << 63), 7, &out) == LinuxKillForm::Invalid);

    EXPECT_TRUE(!LinuxKillBroadcastIncludes(1, 9, true)); // init
    EXPECT_TRUE(!LinuxKillBroadcastIncludes(9, 9, true)); // self
    EXPECT_TRUE(!LinuxKillBroadcastIncludes(5, 9, false));
    EXPECT_TRUE(LinuxKillBroadcastIncludes(5, 9, true));

    LinuxKillFold none{};
    EXPECT_EQ(none.Result(), -3);
    LinuxKillFold denied{};
    denied.Add(-1);
    EXPECT_EQ(denied.Result(), -1);
    denied.Add(0);
    EXPECT_EQ(denied.Result(), 0); // any success wins
}

void TestSetpgidSetsidRules()
{
    // Caller 10 in session 10; child 11 (parent 10, same session, no exec).
    LinuxPgrpTarget child{11, 10, 10, false};
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, child, 11, false), 0);  // own new group
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, child, 10, true), 0);   // existing group in session
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, child, 99, false), -1); // no such group in session
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, child, -5, false), -22);
    LinuxPgrpTarget execd{11, 10, 10, true};
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, execd, 11, false), -13);
    LinuxPgrpTarget stranger{12, 3, 10, false};
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, stranger, 12, false), -3);
    LinuxPgrpTarget other_session{11, 10, 20, false};
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, other_session, 11, false), -1);
    LinuxPgrpTarget leader{10, 1, 10, false};
    EXPECT_EQ(LinuxSetpgidCheck(10, 10, leader, 10, false), -1); // session leader
    EXPECT_EQ(LinuxSetsidCheck(true), -1);
    EXPECT_EQ(LinuxSetsidCheck(false), 0);
}

void TestMsealRequiresMappedRange()
{
    // Pages [0x100000, 0x104000) are mapped except 0x102000.
    auto present = [](u64 va) { return va >= 0x100000ULL && va < 0x104000ULL && va != 0x102000ULL; };
    EXPECT_EQ(LinuxMsealCheckRangeMapped(0x100000ULL, 0x2000ULL, 1024u, present), 0);
    EXPECT_EQ(LinuxMsealCheckRangeMapped(0x100000ULL, 0x4000ULL, 1024u, present), -12); // gap
    EXPECT_EQ(LinuxMsealCheckRangeMapped(0x103000ULL, 0x2000ULL, 1024u, present), -12); // runs past end
    EXPECT_EQ(LinuxMsealCheckRangeMapped(0x100000ULL, 0x2000ULL, 1u, present), -12);    // over probe bound
}

void TestSignalFrameFpuLayoutAndValidation()
{
    constexpr u64 kNormalRsp = 0x00007FFFFFFFE000ULL;
    constexpr u64 kAltBase = 0x0000700000200000ULL;
    constexpr u64 kFrameSize = 1296ULL;
    constexpr u64 kAvxMask = kLinuxXfeatureFp | kLinuxXfeatureSse | kLinuxXfeatureAvx;

    // Image sizes: FXSAVE 512; XSAVE x87+SSE 576; +AVX 832; MAGIC2 adds 4.
    EXPECT_EQ(LinuxFpuXstateSize(false, 0, 2696u), 512u);
    EXPECT_EQ(LinuxFpuXstateSize(true, kLinuxXfeatureFp | kLinuxXfeatureSse, 2696u), 576u);
    EXPECT_EQ(LinuxFpuXstateSize(true, kAvxMask, 2696u), 832u);
    EXPECT_EQ(LinuxFpuXstateSize(true, kAvxMask | 0xE0ULL, 2696u), 2696u); // AVX-512: CPU-reported size
    EXPECT_EQ(LinuxFpuSigframeBytes(true, 832u), 836u);
    EXPECT_EQ(LinuxFpuSigframeBytes(false, 512u), 512u);

    // glibc ucontext_t tail: LinuxUcontextT + tail == 968 bytes.
    EXPECT_EQ(sizeof(LinuxUcontextT) + sizeof(LinuxUcontextGlibcTail), 968u);
    EXPECT_EQ(offsetof(LinuxMcontextT, fpstate), 184u);

    // Layout: FPU area 64-aligned above the frame, frame below it, all under
    // the red zone; on the altstack the whole delivery must fit.
    LinuxStackT disabled{0, kLinuxSsDisable, 0, 0};
    LinuxSignalDeliveryLayout layout{};
    EXPECT_TRUE(LinuxResolveSignalDeliveryStackFpu(kNormalRsp - 8ULL, 0, disabled, kFrameSize, 836u, 64u, &layout));
    EXPECT_EQ(layout.fpstate_va % 64ULL, 0u);
    EXPECT_TRUE(layout.fpstate_va + 836ULL <= kNormalRsp - 8ULL - kLinuxSignalRedZone);
    EXPECT_TRUE(layout.frame_va + kFrameSize <= layout.fpstate_va);
    EXPECT_EQ(layout.frame_va % 16ULL, 0u);
    EXPECT_EQ(layout.retaddr_va, layout.frame_va - 8ULL);
    // Frame-only form reports no FPU area.
    EXPECT_TRUE(LinuxResolveSignalDeliveryStack(kNormalRsp, 0, disabled, kFrameSize, &layout));
    EXPECT_EQ(layout.fpstate_va, 0u);
    // Bad alignment argument is refused.
    EXPECT_FALSE(LinuxResolveSignalDeliveryStackFpu(kNormalRsp, 0, disabled, kFrameSize, 836u, 48u, &layout));
    // A 2 KiB altstack holds the frame but not frame + xstate: forced SIGSEGV.
    LinuxStackT small{kAltBase, 0, 0, 2048ULL};
    EXPECT_TRUE(
        LinuxResolveSignalDeliveryStackFpu(kNormalRsp, kLinuxSaOnstackFlag, small, kFrameSize, 0u, 16u, &layout));
    EXPECT_FALSE(
        LinuxResolveSignalDeliveryStackFpu(kNormalRsp, kLinuxSaOnstackFlag, small, kFrameSize, 836u, 64u, &layout));
    EXPECT_TRUE(layout.altstack_overflow);
    LinuxStackT big{kAltBase, 0, 0, 8192ULL};
    EXPECT_TRUE(
        LinuxResolveSignalDeliveryStackFpu(kNormalRsp, kLinuxSaOnstackFlag, big, kFrameSize, 836u, 64u, &layout));
    EXPECT_TRUE(layout.used_altstack);
    EXPECT_TRUE(layout.retaddr_va >= kAltBase);
    EXPECT_TRUE(layout.fpstate_va + 836ULL <= kAltBase + 8192ULL);

    // fpstate pointer checks.
    EXPECT_TRUE(LinuxFpuUserFpstateVaOk(0x7000001000ULL, 64, 836));
    EXPECT_FALSE(LinuxFpuUserFpstateVaOk(0, 64, 836));
    EXPECT_FALSE(LinuxFpuUserFpstateVaOk(0x7000001010ULL, 64, 836)); // 16- but not 64-aligned
    EXPECT_TRUE(LinuxFpuUserFpstateVaOk(0x7000001010ULL, 16, 512));
    EXPECT_FALSE(LinuxFpuUserFpstateVaOk(kLinuxUserHalfLimit - 512ULL, 64, 836)); // runs past user half
    EXPECT_FALSE(LinuxFpuUserFpstateVaOk(kLinuxUserHalfLimit, 64, 64));

    // Delivery stamps _fpx_sw_bytes + MAGIC2; sigreturn recognises the image.
    static u8 img[kLinuxFpuBufCap];
    std::memset(img, 0, sizeof(img));
    LinuxFpStoreU32(img + kLinuxFpMxcsrOffset, 0x1F80u);
    LinuxFpStoreU64(img + kLinuxXsaveHeaderOffset, kAvxMask);
    LinuxFpuStampSwBytes(img, 832u, kAvxMask);
    EXPECT_EQ(LinuxFpLoadU32(img + 464), kLinuxFpXstateMagic1);
    EXPECT_EQ(LinuxFpLoadU32(img + 468), 836u);
    EXPECT_EQ(LinuxFpLoadU64(img + 472), kAvxMask);
    EXPECT_EQ(LinuxFpLoadU32(img + 480), 832u);
    EXPECT_EQ(LinuxFpLoadU32(img + 832), kLinuxFpXstateMagic2);
    EXPECT_EQ(LinuxFpuUserXstateCopySize(img, true, 832u), 832u);
    EXPECT_EQ(LinuxFpuUserXstateCopySize(img, false, 832u), 0u); // FXSAVE kernel: legacy only
    EXPECT_EQ(LinuxFpuUserXstateCopySize(img, true, 576u), 0u);  // larger than this CPU's image
    LinuxFpStoreU32(img + 480, 512u);                            // below the XSAVE minimum
    EXPECT_EQ(LinuxFpuUserXstateCopySize(img, true, 832u), 0u);
    LinuxFpStoreU32(img + 480, 832u);
    LinuxFpStoreU32(img + 464, 0u); // no MAGIC1
    EXPECT_EQ(LinuxFpuUserXstateCopySize(img, true, 832u), 0u);
    LinuxFpStoreU32(img + 464, kLinuxFpXstateMagic1);

    // Valid full image passes; xfeatures outside sw.xfeatures go to init.
    EXPECT_TRUE(
        LinuxFpuSanitizeRestoreImage(img, 832u, true, kAvxMask, 0xFFFFu, true, kLinuxXfeatureFp | kLinuxXfeatureSse));
    EXPECT_EQ(LinuxFpLoadU64(img + kLinuxXsaveHeaderOffset), kLinuxXfeatureFp | kLinuxXfeatureSse);

    // Every XRSTOR #GP condition is refused.
    LinuxFpStoreU64(img + kLinuxXsaveHeaderOffset, kAvxMask | (1ULL << 9)); // XSTATE_BV beyond XCR0
    EXPECT_FALSE(LinuxFpuSanitizeRestoreImage(img, 832u, true, kAvxMask, 0xFFFFu, true, kAvxMask));
    LinuxFpStoreU64(img + kLinuxXsaveHeaderOffset, kAvxMask);
    LinuxFpStoreU64(img + kLinuxXsaveHeaderOffset + 8, 1ULL << 63); // compacted XCOMP_BV
    EXPECT_FALSE(LinuxFpuSanitizeRestoreImage(img, 832u, true, kAvxMask, 0xFFFFu, true, kAvxMask));
    LinuxFpStoreU64(img + kLinuxXsaveHeaderOffset + 8, 0);
    img[kLinuxXsaveHeaderOffset + 40] = 1; // reserved header byte
    EXPECT_FALSE(LinuxFpuSanitizeRestoreImage(img, 832u, true, kAvxMask, 0xFFFFu, true, kAvxMask));
    img[kLinuxXsaveHeaderOffset + 40] = 0;
    LinuxFpStoreU32(img + kLinuxFpMxcsrOffset, 0x1F80u | 0x10000u); // MXCSR reserved bit
    EXPECT_FALSE(LinuxFpuSanitizeRestoreImage(img, 832u, true, kAvxMask, 0xFFFFu, true, kAvxMask));
    EXPECT_TRUE(LinuxFpuSanitizeRestoreImage(img, 512u + 64u, true, kAvxMask, 0xFFFFu, false, 0));
    // FXSAVE-only restore masks MXCSR (Linux) and rebuilds the header.
    EXPECT_EQ(LinuxFpLoadU32(img + kLinuxFpMxcsrOffset), 0x1F80u);
    EXPECT_EQ(LinuxFpLoadU64(img + kLinuxXsaveHeaderOffset), kLinuxXfeatureFp | kLinuxXfeatureSse);
    EXPECT_EQ(LinuxFpLoadU64(img + kLinuxXsaveHeaderOffset + 8), 0u);
    LinuxFpStoreU32(img + kLinuxFpMxcsrOffset, 0xFFFFFFFFu);
    EXPECT_TRUE(LinuxFpuSanitizeRestoreImage(img, 512u, false, 0, 0xFFBFu, false, 0));
    EXPECT_EQ(LinuxFpLoadU32(img + kLinuxFpMxcsrOffset), 0xFFBFu);
    // Undersized staging is refused.
    EXPECT_FALSE(LinuxFpuSanitizeRestoreImage(img, 512u, true, kAvxMask, 0xFFFFu, true, kAvxMask));

    // Init image and MXCSR_MASK default.
    LinuxFpuBuildInitImage(img, 576u);
    EXPECT_EQ(img[0], 0x7Fu);
    EXPECT_EQ(img[1], 0x03u);
    EXPECT_EQ(LinuxFpLoadU32(img + kLinuxFpMxcsrOffset), 0x1F80u);
    EXPECT_EQ(LinuxFpLoadU64(img + kLinuxXsaveHeaderOffset), 0u);
    EXPECT_EQ(LinuxFpuMxcsrMask(img), kLinuxDefaultMxcsrMask);
    LinuxFpStoreU32(img + kLinuxFpMxcsrMaskOffset, 0xFFFFu);
    EXPECT_EQ(LinuxFpuMxcsrMask(img), 0xFFFFu);
}

} // namespace

int main()
{
    TestSysvIpcAbiLayoutsAndRoundTrips();
    TestPosixMqAttrAndNonblockToggle();
    TestSiginfoAndUcontextAbiAndRoundTrip();
    TestSigaltstackAndSaOnstackDelivery();
    TestMsealValidationCoalescingAndEnforcement();
    TestSigaltstackAutodisarmReportAndOverflow();
    TestAltstackTableForkDisarmAndEviction();
    TestMsealForkCopyAndFailClosedOverflow();
    TestMsgsndSizeGate();
    TestSignalFrameFpuLayoutAndValidation();
    TestMsealRequiresMappedRange();
    TestTimerClockAndSigeventRules();
    TestKillPidForms();
    TestCpuClockEncoding();
    TestTimerExpiryOverrun();
    TestSigQueueAdmissionAndOrder();
    TestThreadPendingTable();
    TestQueuedSiginfoAndSignalfdLayout();
    TestSetpgidSetsidRules();
    return duetos_host_test::finish_main("linux_ipc_signal_depth_wave25");
}
