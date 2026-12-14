# dp20-network: DP-20 per-device DMA domains for the wired NIC and virtio-net /
# virtio-vsock drivers. Included from tests/host/CMakeLists.txt.
#
# test_dma_strict_network runs the drivers' real DMA staging and release
# functions (extracted verbatim with host_kernel_function) against the real
# kernel/mm/dma.cpp per-device registry and a recording fake IOMMU behind the
# mm::DmaIommuOps seam. It proves, per driver:
#   - every descriptor / ring-base address the driver hands the device lies in
#     a range registered for that device (DmaRangeIsMapped on an isolated
#     domain),
#   - a failed DmaDeviceAttach refuses the bind with nothing allocated,
#   - a map failure part-way through staging rolls back to zero mapped pages,
#     zero leaked frames and a destroyed domain (balanced map/unmap),
#   - a detach failure quarantines the BDF so the next bind is refused.
#
# The configure-time checks below pin (a) the constants and descriptor layouts
# the test re-declares so it cannot drift from the driver silently, and (b)
# the source contract that no converted driver allocates device-visible memory
# outside its domain any more.

if(NOT MSVC)
    add_host_test(dma_strict_network)
    target_compile_definitions(test_dma_strict_network PRIVATE DUETOS_HOST_TEST=1)
    target_sources(test_dma_strict_network PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/mm/dma.cpp")
    target_link_libraries(test_dma_strict_network PRIVATE Threads::Threads)

    host_kernel_function(dma_strict_network drivers/net/pcnet.cpp "bool DmaFits32" dsn_pcnet_dma_fits32)
    host_kernel_function(dma_strict_network drivers/net/pcnet.cpp "bool AllocateDmaStorage" dsn_pcnet_alloc)
    host_kernel_function(dma_strict_network drivers/net/pcnet.cpp "void FreeDmaStorage" dsn_pcnet_free)
    host_kernel_function(dma_strict_network drivers/net/net.cpp "bool E1000AllocDmaStorage" dsn_e1000_alloc)
    host_kernel_function(dma_strict_network drivers/net/net.cpp "void E1000FreeDmaStorage" dsn_e1000_free)
    host_kernel_function(dma_strict_network drivers/net/intel_wired.cpp "bool AllocateDmaStorage" dsn_intel_alloc)
    host_kernel_function(dma_strict_network drivers/net/intel_wired.cpp "void ReleaseDmaStorage" dsn_intel_release)
    host_kernel_function(dma_strict_network drivers/net/rtl8125.cpp "bool AllocateDmaStorage" dsn_rtl_alloc)
    host_kernel_function(dma_strict_network drivers/net/rtl8125.cpp "void ReleaseDmaStorage" dsn_rtl_release)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_net.cpp "bool AllocatePacketBuffers" dsn_vnet_alloc)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_net.cpp "void FreeDmaStorage" dsn_vnet_free)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_queue.cpp "bool AllocZeroPage" dsn_vq_alloc_zero)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_queue.cpp "void FreeZeroPage" dsn_vq_free_zero)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_queue.cpp "bool VirtioDmaAllocPage" dsn_vq_alloc_page)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_queue.cpp "void VirtioDmaFreePage" dsn_vq_free_page)
    host_kernel_function(dma_strict_network drivers/virtio/virtio_queue.cpp "void VirtioQueueTeardown" dsn_vq_teardown)

    # (a) Mirrors of driver-private constants / layouts the test re-declares.
    foreach(_dsn_pair
            "drivers/net/net.cpp|constexpr u32 kE1000RxRingSlots = 256;"
            "drivers/net/net.cpp|constexpr u32 kE1000TxRingSlots = 256;"
            "drivers/net/net.cpp|constexpr u32 kE1000RxBufBytes = 2048;"
            "drivers/net/net.cpp|struct alignas(16) E1000RxDesc\n{\n    u64 addr;\n    u16 length;\n    u16 checksum;\n    u8 status;\n    u8 errors;\n    u16 special;\n};"
            "drivers/net/net.cpp|struct alignas(16) E1000TxDesc\n{\n    u64 addr;\n    u16 length;\n    u8 cso;\n    u8 cmd;\n    u8 sta;\n    u8 css;\n    u16 special;\n};"
            "drivers/net/pcnet.cpp|constexpr u32 kRingLog2 = 3;"
            "drivers/net/rtl8125.cpp|struct Descriptor\n{\n    u32 options1;\n    u32 options2;\n    u64 address;\n};"
            "drivers/virtio/virtio_net.cpp|constexpr u32 kRxBuffersPerFrame = static_cast<u32>(mm::kPageSize / contract::kRxBufferBytes);"
            "drivers/virtio/virtio_net.cpp|constexpr u32 kRxFrames = contract::kRxSlots / kRxBuffersPerFrame;")
        string(FIND "${_dsn_pair}" "|" _dsn_bar)
        string(SUBSTRING "${_dsn_pair}" 0 ${_dsn_bar} _dsn_file)
        math(EXPR _dsn_text_at "${_dsn_bar} + 1")
        string(SUBSTRING "${_dsn_pair}" ${_dsn_text_at} -1 _dsn_text)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${_dsn_file}" _dsn_src)
        string(FIND "${_dsn_src}" "${_dsn_text}" _dsn_at)
        if(_dsn_at LESS 0)
            message(FATAL_ERROR "${_dsn_file} no longer has `${_dsn_text}`: update test_dma_strict_network.cpp")
        endif()
    endforeach()

    # (b) Source contract: converted drivers allocate device-visible memory only
    # through their DmaDevice. The wired drivers never use the two-argument
    # (domain-less) AllocDmaCoherent; virtio-net / virtio-vsock never hand the
    # device a raw frame from the frame allocator.
    foreach(_dsn_file drivers/net/net.cpp drivers/net/pcnet.cpp drivers/net/rtl8125.cpp drivers/net/intel_wired.cpp)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${_dsn_file}" _dsn_src)
        string(REGEX MATCH "AllocDmaCoherent\\([^*]" _dsn_hit "${_dsn_src}")
        if(_dsn_hit)
            message(FATAL_ERROR "${_dsn_file} calls the domain-less AllocDmaCoherent: use the DmaDevice overload (DP-20)")
        endif()
        string(FIND "${_dsn_src}" "mm::DmaDeviceAttach(" _dsn_at)
        if(_dsn_at LESS 0)
            message(FATAL_ERROR "${_dsn_file} no longer attaches a DMA device (DP-20)")
        endif()
    endforeach()
    foreach(_dsn_file drivers/virtio/virtio_net.cpp drivers/virtio/virtio_vsock.cpp)
        file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/${_dsn_file}" _dsn_src)
        foreach(_dsn_banned "mm::AllocateFrame(" "mm::FreeFrame(")
            string(FIND "${_dsn_src}" "${_dsn_banned}" _dsn_at)
            if(NOT _dsn_at LESS 0)
                message(FATAL_ERROR "${_dsn_file} uses ${_dsn_banned}: device-visible pages must come from VirtioDmaAllocPage (DP-20)")
            endif()
        endforeach()
    endforeach()
endif()
