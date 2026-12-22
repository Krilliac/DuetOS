# Hosted tests of the wired NIC drivers' data paths. Included from
# tests/host/CMakeLists.txt. Each test compiles the drivers' own functions
# (host_kernel_function) over fake rings and registers; nic_path_stubs.h
# supplies the scheduler, lock and stack services.

if(NOT MSVC)
    add_host_test(nic_virtio_net_path)
    target_compile_definitions(test_nic_virtio_net_path PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_queue.cpp "void VirtioQueuePublish" nvp_queue_publish)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_queue.cpp "bool VirtioQueueTryPop" nvp_queue_try_pop)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "void MarkDeviceFaulted" nvp_mark_faulted)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "void PostRxDescriptor" nvp_post_rx)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "void ReleaseOperation" nvp_release_operation)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "u32 DrainRx" nvp_drain_rx)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "bool AllocatePacketBuffers" nvp_alloc_buffers)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "enum class LifecyclePhase" "\n};" nvp_lifecycle_phase)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "constexpr u32 kRxBuffersPerFrame" ";" nvp_rx_buffers_per_frame)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "constexpr u32 kRxFrames" ";" nvp_rx_frames)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "struct NetState\n{" "\n};" nvp_net_state)
endif()
