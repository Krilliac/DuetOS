// Console half of the probe-unwind sweep; see test_virtio_probe_unwind.cpp.
// A separate target so a console link or hang problem cannot block the
// virtio-scsi / virtio-vsock coverage.
#define DUETOS_L01B_CONSOLE_SWEEP 1
#include "test_virtio_probe_unwind.cpp"
