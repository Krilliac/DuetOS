# dp20-audio-other: DP-20 per-device DMA domains for virtio-rng and
# virtio-balloon (runtime: real mm/dma.cpp + virtio_queue.cpp + the class
# drivers against a recording fake IOMMU; inflated balloon frames are never
# mapped) and the HDA / audio_backend / virtio-console / virtio-input source
# contract. GCC/Clang only: dma.cpp's host build and virtio_queue.cpp use
# __atomic builtins and inline asm.
if(NOT MSVC)
    add_host_test(dma_strict_audio_other)
    target_compile_definitions(
        test_dma_strict_audio_other
        PRIVATE
            DUETOS_HOST_TEST=1
            DUETOS_SOURCE_DIR="${CMAKE_SOURCE_DIR}/../.."
    )
    target_sources(
        test_dma_strict_audio_other
        PRIVATE
            "${CMAKE_SOURCE_DIR}/../../kernel/mm/dma.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_queue.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_rng.cpp"
            "${CMAKE_SOURCE_DIR}/../../kernel/drivers/virtio/virtio_balloon.cpp"
    )
    target_link_libraries(test_dma_strict_audio_other PRIVATE Threads::Threads)
endif()
