# Storage driver throughput / latency tests (NVMe, AHCI, virtio-blk, USB mass
# storage). Included from tests/host/CMakeLists.txt.

if(NOT MSVC)
    # Lost completion wake-ups: the real driver wait loops on the real
    # scheduler wait primitives, with the interrupt fired inside the window.
    add_host_test(storage_wait_lost_wake)
    target_compile_definitions(test_storage_wait_lost_wake PRIVATE DUETOS_HOST_TEST=1)
    host_kernel_function(storage_wait_lost_wake sched/sched.cpp "void WaitQueueBlockCurrentUntilLocked" swl_block_until_locked)
    host_kernel_function(storage_wait_lost_wake sched/sched.cpp "bool WaitQueueBlockTimeout" swl_block_timeout)
    host_kernel_function_optional(storage_wait_lost_wake sched/sched.cpp "WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout" swl_block_if_seq_timeout)
    host_kernel_function(storage_wait_lost_wake drivers/storage/nvme.cpp "void ConsumeCqSlot" swl_nvme_consume_cq_slot)
    host_kernel_function(storage_wait_lost_wake drivers/storage/nvme.cpp "void NvmeIrqHandlerFor" swl_nvme_irq_handler_for)
    host_kernel_function(storage_wait_lost_wake drivers/storage/nvme.cpp "CqeWait WaitForCqe" swl_nvme_wait_for_cqe)
    host_kernel_function(storage_wait_lost_wake drivers/storage/ahci.cpp "bool IssueSlot0" swl_ahci_issue_slot0)
    host_kernel_function(storage_wait_lost_wake drivers/virtio/virtio_blk.cpp "u32 DrainUsedRingLocked" swl_vblk_drain_used_ring_locked)
    host_kernel_function_optional(storage_wait_lost_wake drivers/virtio/virtio_blk.cpp "void WakeSlotOwners" swl_vblk_wake_slots)
    host_kernel_function(storage_wait_lost_wake drivers/virtio/virtio_blk.cpp "u32 DrainCompletedSlots" swl_vblk_drain_completed_slots)
    host_kernel_function(storage_wait_lost_wake drivers/virtio/virtio_blk.cpp "u32 FinalSweepLockedDrain" swl_vblk_final_sweep)
    host_kernel_function(storage_wait_lost_wake drivers/virtio/virtio_blk.cpp "bool WaitForSlot" swl_vblk_wait_for_slot)
    # QuiesceDevice wakes the slot owners; hand its two older harnesses the body.
    host_kernel_function(virtio_blk_dp19 drivers/virtio/virtio_blk.cpp "void WakeSlotOwners" vbd_wake_slot_owners)
    host_kernel_function(virtio_w3u_c2 drivers/virtio/virtio_blk.cpp "void WakeSlotOwners" w3uc2_wake_slot_owners)
    # An HBA whose engine will not halt loses bus mastering until it does.
    host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "void StopStuckHbaDma" storage_io_stop_stuck_hba)
    host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool Slot0NamesCallerMemory" storage_io_slot0_names_caller)
    host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool HbaDmaCut" storage_io_hba_dma_cut)
    host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool EnableBusMasterUnlessStuck" storage_io_enable_bme)
    # NVMe DMA straight from caller pages, and proof that it ended.
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "SqEntry MakeRwEntry" storage_io_nvme_rw_entry)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeDirectPhys" storage_io_nvme_direct_phys)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeDmaSeenStopped" storage_io_nvme_dma_stopped)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "NvmeDirectResult NvmeDoIoDirect" storage_io_nvme_do_io_direct)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool ReattachController" storage_io_nvme_reattach)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void TeardownController" storage_io_nvme_teardown_ctrl)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "void NvmeTeardown" storage_io_nvme_teardown)
    # The whole AHCI driver on a model HBA. Only the register accessor's body is
    # replaced, so a write can have its hardware effect.
    add_host_test(storage_ahci_stuck_engine)
    target_compile_definitions(test_storage_ahci_stuck_engine PRIVATE DUETOS_HOST_TEST=1)
    target_compile_options(test_storage_ahci_stuck_engine PRIVATE -Wno-sign-conversion) # as the kernel build
    set(_sio_ahci "${CMAKE_CURRENT_SOURCE_DIR}/../../kernel/drivers/storage/ahci.cpp")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_sio_ahci}")
    file(READ "${_sio_ahci}" _sio_src)
    set(_sio_reg "volatile u32& Reg(volatile u8* base, u64 off)\n{\n    return *reinterpret_cast<volatile u32*>(base + off);\n}")
    string(FIND "${_sio_src}" "${_sio_reg}" _sio_at)
    if(_sio_at LESS 0)
        message(FATAL_ERROR "ahci.cpp's Reg() changed: update storage_io.cmake")
    endif()
    string(REPLACE "${_sio_reg}" "::AhciRegProxy Reg(volatile u8* base, u64 off)\n{\n    return ::AhciRegProxy{base, off};\n}" _sio_src "${_sio_src}")
    file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/storage_io_ahci_driver.inc" CONTENT "${_sio_src}")
    target_include_directories(test_storage_ahci_stuck_engine PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endif()
