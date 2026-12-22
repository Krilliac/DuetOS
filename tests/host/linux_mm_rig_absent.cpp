// Link targets for the parts of syscall_mm.cpp that no test on linux_mm_rig.h
// reaches (file and memfd mappings, page protection, JIT pages). Weak, so a
// test can bring its own model of one; calling one of these aborts the test.

#include <cstdio>
#include <cstdlib>

#define ABSENT(symbol)                                                                                                 \
    extern "C" __attribute__((weak, noreturn)) void symbol()                                                           \
    {                                                                                                                  \
        std::fprintf(stderr, "not modelled by linux_mm_rig.h: %s\n", #symbol);                                         \
        std::abort();                                                                                                  \
    }

ABSENT(_ZN6duetos10subsystems5linux8internal16MemfdProtectPageEPNS_4core7ProcessEyy)
ABSENT(_ZN6duetos10subsystems5linux8internal19MemfdAbortMapSharedEPNS2_19MemfdMapReservationE)
ABSENT(_ZN6duetos10subsystems5linux8internal20MemfdCommitMapSharedEPNS2_19MemfdMapReservationE)
ABSENT(_ZN6duetos10subsystems5linux8internal21MemfdRangeDeniesWriteEPNS_4core7ProcessEyy)
ABSENT(_ZN6duetos10subsystems5linux8internal21MemfdReserveMapSharedEPNS_4core7ProcessEjyyyybPNS2_19MemfdMapReservationE)
ABSENT(_ZN6duetos10subsystems5linux8internal23LinuxMmapFilePageCachedEPNS_4core7ProcessERKNS4_7LinuxFdEjyyyyb)
ABSENT(_ZN6duetos10subsystems5linux8internal24LinuxReadRegularVfsBytesEPNS_4core7ProcessERKNS4_7LinuxFdEyPvy)
ABSENT(_ZN6duetos10subsystems5linux8internal9MemfdReadEjyPvy)
ABSENT(_ZN6duetos10subsystems5linux8internal9MemfdSizeEj)
ABSENT(_ZN6duetos2fs5fat3211Fat32ReadAtEPKNS1_6VolumeEPKNS1_8DirEntryEyPvy)
ABSENT(_ZN6duetos2fs5fat3211Fat32VolumeEj)
ABSENT(_ZN6duetos2fs6duetfs33DeviceForMountHandleForGenerationEjj)
ABSENT(_ZN6duetos2mm10PhysToVirtEy)
ABSENT(_ZN6duetos2mm20AddressSpaceProbePteEPKNS0_12AddressSpaceEy)
ABSENT(_ZN6duetos2mm23AddressSpaceFlipJitPageEPNS0_12AddressSpaceEyb)
ABSENT(_ZN6duetos2mm23AddressSpaceMarkJitPageEPNS0_12AddressSpaceEy)
ABSENT(_ZN6duetos2mm25AddressSpaceSetForkPolicyEPNS0_12AddressSpaceEyyNS0_10ForkPolicyE)
ABSENT(_ZN6duetos2mm25AddressSpaceSyncFileRangeEPNS0_12AddressSpaceEyy)
ABSENT(_ZN6duetos2mm26AddressSpaceReadUserMemoryEPNS0_12AddressSpaceEyPvy)
ABSENT(_ZN6duetos2mm27AddressSpaceFileRangeCoversEPKNS0_12AddressSpaceEy)
ABSENT(_ZN6duetos2mm27AddressSpaceProtectUserPageEPNS0_12AddressSpaceEyy)
ABSENT(_ZN6duetos2mm27AddressSpaceWriteUserMemoryEPNS0_12AddressSpaceEyPKvy)
ABSENT(_ZN6duetos2mm28AddressSpaceProtectFileRangeEPNS0_12AddressSpaceEyyyb)
ABSENT(
    _ZN6duetos2mm52AddressSpaceCommitUserReservationReplacingOwnedRangeEPNS0_12AddressSpaceERKNS0_28AddressSpaceReservationTokenEyyyy)
ABSENT(_ZN6duetos4core14LinuxFdAcquireEPNS0_7ProcessEjhPNS0_15LinuxFdAcquiredE)
ABSENT(_ZN6duetos4core18LinuxFdIoGuardExitEPNS0_14LinuxFdIoGuardE)
ABSENT(_ZN6duetos4core19LinuxFdIoGuardEnterEPKNS0_15LinuxFdAcquiredEPNS0_14LinuxFdIoGuardE)
ABSENT(_ZN6duetos4core22LinuxFdAcquiredReleaseEPNS0_15LinuxFdAcquiredE)
ABSENT(_ZN6duetos4core28LinuxFdIoGuardGetStatusFlagsEPKNS0_14LinuxFdIoGuardEPj)
ABSENT(
    _ZN6duetos4core29LinuxFdRefreshRetainedRegularEPKNS0_15LinuxFdAcquiredEPKNS0_14LinuxFdIoGuardEPNS0_7Process7LinuxFdE)
ABSENT(_ZN6duetos5sched15SchedSleepTicksEy)
