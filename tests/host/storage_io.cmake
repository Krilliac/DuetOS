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
    host_kernel_function(storage_ahci_slot0_recovery_deep drivers/storage/ahci.cpp "bool EnableBusMasterUnlessStuck" storage_io_enable_bme)
    # NVMe DMA straight from caller pages, and proof that it ended.
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "SqEntry MakeRwEntry" storage_io_nvme_rw_entry)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeDirectPhys" storage_io_nvme_direct_phys)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "bool NvmeDmaSeenStopped" storage_io_nvme_dma_stopped)
    host_kernel_function(storage_nvme_cid_timeout_deep drivers/storage/nvme.cpp "NvmeDirectResult NvmeDoIoDirect" storage_io_nvme_do_io_direct)
endif()
