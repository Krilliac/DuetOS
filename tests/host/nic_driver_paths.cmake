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
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "bool DeviceFaulted" nvp_device_faulted)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "bool ReclaimTxLocked" nvp_reclaim_tx)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "bool SendFrame" nvp_send_frame)
    host_kernel_function(nic_virtio_net_path drivers/virtio/virtio_net.cpp "void VirtioNetHealthPoll" nvp_health_poll)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "enum class LifecyclePhase" "\n};" nvp_lifecycle_phase)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "constexpr u32 kRxBuffersPerFrame" ";" nvp_rx_buffers_per_frame)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "constexpr u32 kRxFrames" ";" nvp_rx_frames)
    fuvm_extract_span(nic_virtio_net_path drivers/virtio/virtio_net.cpp "struct NetState\n{" "\n};" nvp_net_state)

    add_host_test(nic_rtl8125_path)
    target_compile_definitions(test_nic_rtl8125_path PRIVATE DUETOS_HOST_TEST=1)
    fuvm_extract_span(nic_rtl8125_path drivers/net/rtl8125.cpp "struct Descriptor\n{" "\n};" nrp_descriptor)
    fuvm_extract_span(nic_rtl8125_path drivers/net/rtl8125.cpp "struct Context\n{" "\n};" nrp_context)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "bool Rtl8125IsGone" nrp_is_gone)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "void ReclaimTxLocked" nrp_reclaim_tx)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "bool StackTx" nrp_stack_tx)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "void Poll" nrp_poll)
    fuvm_extract_span(nic_rtl8125_path drivers/net/rtl8125.cpp "constexpr u8 kCmdReset" "\n\n" nrp_command_bits)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "void FreeDma" nrp_free_dma)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "bool RestorePciCommandSafe" nrp_restore_command)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "bool AbortPreactivation" nrp_abort)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "bool Rtl8125BringUp" nrp_bring_up)
    host_kernel_function(nic_rtl8125_path drivers/net/rtl8125.cpp "bool Rtl8125QuiesceAll" nrp_quiesce)

    add_host_test(nic_pcnet_path)
    target_compile_definitions(test_nic_pcnet_path PRIVATE DUETOS_HOST_TEST=1)
    fuvm_extract_span(nic_pcnet_path drivers/net/pcnet.cpp "struct PcnetCtx\n{" "\n};" npp_context)
    host_kernel_function(nic_pcnet_path drivers/net/pcnet.cpp "bool AcquireOperation" npp_acquire)
    host_kernel_function(nic_pcnet_path drivers/net/pcnet.cpp "void ReleaseOperation" npp_release)
    host_kernel_function(nic_pcnet_path drivers/net/pcnet.cpp "bool PcnetIsGone" npp_is_gone)
    host_kernel_function(nic_pcnet_path drivers/net/pcnet.cpp "u32 DrainRx" npp_drain_rx)
    host_kernel_function(nic_pcnet_path drivers/net/pcnet.cpp "void RxPollEntry" npp_poll_entry)

    add_host_test(nic_gone_teardown)
    target_compile_definitions(test_nic_gone_teardown PRIVATE DUETOS_HOST_TEST=1)
    fuvm_extract_span(nic_gone_teardown drivers/net/net.cpp "struct alignas(16) E1000RxDesc\n{" "\n};" ngt_e1000_rx_desc)
    fuvm_extract_span(nic_gone_teardown drivers/net/net.cpp "struct alignas(16) E1000TxDesc\n{" "\n};" ngt_e1000_tx_desc)
    fuvm_extract_span(nic_gone_teardown drivers/net/net.cpp "struct E1000Ctx\n{" "\n};" ngt_e1000_context)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "bool E1000IsGone" ngt_e1000_is_gone)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "bool E1000UpdatePciCommand" ngt_e1000_update_command)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "bool E1000DisableBusMaster" ngt_e1000_disable_bme)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "bool E1000RestorePciCommand" ngt_e1000_restore_command)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "bool E1000DisarmGone" ngt_e1000_disarm_gone)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "bool E1000DisableHardware" ngt_e1000_disable_hardware)
    host_kernel_function(nic_gone_teardown drivers/net/net.cpp "void E1000RxPollEntry" ngt_e1000_poll_entry)
    host_kernel_function(nic_gone_teardown drivers/net/pcnet.cpp "bool UpdatePciCommand" ngt_pcnet_update_command)
    host_kernel_function(nic_gone_teardown drivers/net/pcnet.cpp "bool DisableBusMaster" ngt_pcnet_disable_bme)
    host_kernel_function(nic_gone_teardown drivers/net/pcnet.cpp "bool RestoreSafePciCommand" ngt_pcnet_restore_command)
    host_kernel_function(nic_gone_teardown drivers/net/pcnet.cpp "bool StopHardwareAndDisarm" ngt_pcnet_stop)
    host_kernel_function(nic_gone_teardown drivers/net/intel_wired.cpp "bool RestorePciCommandSafe" ngt_intel_restore_command)

    # The clock is tests/fuzz/host_shim/time/tick.h.
    add_host_test(dhcp_client)
    target_compile_definitions(test_dhcp_client PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(
        test_dhcp_client
        PRIVATE -Wno-conversion -Wno-sign-conversion -Wno-unused-variable -Wno-unused-parameter
    )
    target_include_directories(test_dhcp_client BEFORE PRIVATE "${CMAKE_SOURCE_DIR}/../fuzz/host_shim")
    target_include_directories(test_dhcp_client PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/parsers_rust/include")
    foreach(source stack dns_cache firewall socket tcp tcp_segment tcp_timer tcp_cubic tcp_bbr tcp_sack ipv6)
        target_sources(test_dhcp_client PRIVATE "${CMAKE_SOURCE_DIR}/../../kernel/net/${source}.cpp")
    endforeach()
    target_sources(
        test_dhcp_client
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/net_stubs.cpp"
            "${CMAKE_SOURCE_DIR}/../fuzz/host_shim/fs_stubs.cpp"
    )
    add_dependencies(test_dhcp_client duetos_net_parsers_host_rust)
    target_link_libraries(test_dhcp_client PRIVATE Threads::Threads "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
    set_property(TARGET test_dhcp_client APPEND PROPERTY LINK_DEPENDS "${DUETOS_NET_PARSERS_HOST_STATICLIB}")
    fuvm_extract_span(dhcp_client drivers/net/net.cpp "enum class NicRegistryState : u8\n{" "\n};" dhc_registry_state)
    host_kernel_function(dhcp_client drivers/net/net.cpp "void NetHealthPoll" dhc_health_poll)
    host_kernel_function(dhcp_client drivers/net/net.cpp "void NetRegistrySetLinkState" dhc_set_link)
endif()
