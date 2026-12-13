# dp20-storage: DP-20 per-device DMA domains for the NVMe, AHCI, virtio-blk and
# virtio-scsi drivers. Included from tests/host/CMakeLists.txt.
#
# test_dma_strict_storage runs the drivers' real DMA functions (extracted
# verbatim with host_kernel_function) against the real kernel/mm/dma.cpp
# per-device registry and a recording fake IOMMU behind the mm::DmaIommuOps
# seam. It proves:
#   - every address the NVMe bring-up programs lies in a range registered for
#     the controller and mapped in its domain,
#   - a failed DmaDeviceAttach refuses the bind before bus mastering,
#   - every NVMe init-failure path (each step, each map call) balances map and
#     unmap and destroys the domain,
#   - AHCI accepts only registered ranges (panic bounce read-only) and detach
#     balances,
#   - the virtio-blk quiesce park keeps the DMA identity for re-init.
#
# The configure-time checks below pin (a) the constants the test re-declares,
# and (b) the source contract that the converted drivers hand the device no
# memory outside their domain.

if(NOT MSVC)
    add_host_test(dma_strict_storage)
    target_compile_definitions(test_dma_strict_storage PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_dma_strict_storage PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/mm/dma.cpp")
    target_link_libraries(test_dma_strict_storage PRIVATE Threads::Threads)

    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "void ZeroFrame" dss_nvme_zero_frame)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "mm::PhysAddr AllocZeroedPage" dss_nvme_alloc_zeroed_page)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "mm::PhysAddr NvmeDmaAlloc" dss_nvme_dma_alloc)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "void NvmeDmaFree" dss_nvme_dma_free)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "void NvmeDmaReleaseCmdPage" dss_nvme_release_cmd_page)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "bool QueueInit" dss_nvme_queue_init)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "bool NvmeDmaAttach" dss_nvme_dma_attach)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "void NvmeDmaDetach" dss_nvme_dma_detach)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "void FreeControllerDmaResources" dss_nvme_free_resources)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "bool RegisterAsBlockDevice" dss_nvme_register_block)
    host_kernel_function(dma_strict_storage drivers/storage/nvme.cpp "bool BringUpController" dss_nvme_bringup)
    host_kernel_function(dma_strict_storage drivers/storage/ahci.cpp "bool AhciDmaReachable" dss_ahci_dma_reachable)
    host_kernel_function(dma_strict_storage drivers/storage/ahci.cpp "bool AhciDmaAttach" dss_ahci_dma_attach)
    host_kernel_function(dma_strict_storage drivers/storage/ahci.cpp "void AhciDmaDetach" dss_ahci_dma_detach)
    host_kernel_function(dma_strict_storage drivers/virtio/virtio_blk.cpp "bool ParkKeepingDmaDomain" dss_vblk_park_keeping)
    # test_virtio_blk_dp19 compiles QuiesceDevice / VirtioBlkTryReinit verbatim;
    # both now park through ParkKeepingDmaDomain, so hand it that body too.
    if(TARGET test_virtio_blk_dp19)
        host_kernel_function(virtio_blk_dp19 drivers/virtio/virtio_blk.cpp "bool ParkKeepingDmaDomain" vbd_park_keeping)
    endif()

    # (a) Driver-private constants the test re-declares.
    foreach(_dss_pair
            "drivers/storage/nvme.cpp|constexpr u32 kSqEntryBytes = 64;"
            "drivers/storage/nvme.cpp|constexpr u32 kCqEntryBytes = 16;"
            "drivers/storage/nvme.cpp|constexpr u32 kIoBufPages = 16;"
            "drivers/storage/ahci.cpp|constexpr u64 kMaxControllers = 4;"
            "drivers/storage/ahci.cpp|constexpr u32 kPanicBounceBytes = 4096u;")
        string(FIND "${_dss_pair}" "|" _dss_bar)
        string(SUBSTRING "${_dss_pair}" 0 ${_dss_bar} _dss_file)
        math(EXPR _dss_text_at "${_dss_bar} + 1")
        string(SUBSTRING "${_dss_pair}" ${_dss_text_at} -1 _dss_text)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${_dss_file}" _dss_src)
        string(FIND "${_dss_src}" "${_dss_text}" _dss_at)
        if(_dss_at LESS 0)
            message(FATAL_ERROR "${_dss_file} no longer has `${_dss_text}`: update test_dma_strict_storage.cpp")
        endif()
    endforeach()

    # (b) Source contract.
    # NVMe: raw frames come only from AllocZeroedPage / AllocateContiguousFrames
    # inside NvmeDmaAlloc (one call each), which maps them before returning.
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/drivers/storage/nvme.cpp" _dss_src)
    foreach(_dss_call "AllocZeroedPage();" "mm::AllocateContiguousFrames(" "mm::AllocateFrame(")
        string(REPLACE "${_dss_call}" "${_dss_call}\n" _dss_split "${_dss_src}")
        string(LENGTH "${_dss_src}" _dss_len0)
        string(LENGTH "${_dss_split}" _dss_len1)
        math(EXPR _dss_count "${_dss_len1} - ${_dss_len0}")
        if(NOT _dss_count EQUAL 1)
            message(FATAL_ERROR "nvme.cpp has ${_dss_count} `${_dss_call}` sites; device-visible pages must come from NvmeDmaAlloc (DP-20)")
        endif()
    endforeach()
    # AHCI: never the domain-less AllocDmaCoherent; attach before bus mastering;
    # both block registrations hand the layer the HBA's DmaDevice.
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/drivers/storage/ahci.cpp" _dss_src)
    string(REGEX MATCH "AllocDmaCoherent\\(mm::" _dss_hit "${_dss_src}")
    if(_dss_hit)
        message(FATAL_ERROR "ahci.cpp calls the domain-less AllocDmaCoherent: use the DmaDevice overload (DP-20)")
    endif()
    string(FIND "${_dss_src}" "if (!AhciDmaAttach(cc, dev.addr))" _dss_attach_at)
    string(FIND "${_dss_src}" "EnableMmioAndBusMaster(dev.addr);" _dss_bme_at)
    if(_dss_attach_at LESS 0 OR _dss_bme_at LESS _dss_attach_at)
        message(FATAL_ERROR "ahci.cpp must attach the HBA's DMA device before enabling bus mastering (DP-20)")
    endif()
    string(REGEX MATCHALL "desc\\.dma_device = " _dss_hits "${_dss_src}")
    list(LENGTH _dss_hits _dss_count)
    if(NOT _dss_count EQUAL 2)
        message(FATAL_ERROR "ahci.cpp must set BlockDesc::dma_device at both registrations (DP-20)")
    endif()
    # virtio-blk / virtio-scsi: no raw frame-allocator pages; virtio-blk hands
    # the block layer its DmaDevice and never parks through its own layout
    # (that would destroy the domain the rings live in).
    foreach(_dss_file drivers/virtio/virtio_blk.cpp drivers/virtio/virtio_scsi.cpp)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${_dss_file}" _dss_src)
        foreach(_dss_banned "mm::AllocateFrame(" "mm::FreeFrame(")
            string(FIND "${_dss_src}" "${_dss_banned}" _dss_at)
            if(NOT _dss_at LESS 0)
                message(FATAL_ERROR "${_dss_file} uses ${_dss_banned}: device-visible pages must come from VirtioDmaAllocPage (DP-20)")
            endif()
        endforeach()
    endforeach()
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_blk.cpp" _dss_src)
    foreach(_dss_need "desc.dma_device = layout.dma_device;" "!ParkKeepingDmaDomain(dev->layout)")
        string(FIND "${_dss_src}" "${_dss_need}" _dss_at)
        if(_dss_at LESS 0)
            message(FATAL_ERROR "virtio_blk.cpp no longer has `${_dss_need}` (DP-20)")
        endif()
    endforeach()
    string(FIND "${_dss_src}" "VirtioPciParkUnclaimed(&dev->layout)" _dss_at)
    if(NOT _dss_at LESS 0)
        message(FATAL_ERROR "virtio_blk.cpp parks through dev->layout: the quiesce would destroy the DMA domain (DP-20)")
    endif()
endif()
