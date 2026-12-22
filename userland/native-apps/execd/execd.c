#include "worker.h"

#include "duet/service_control.h"
#include "duet/syscall.h"
#include "unistd.h"

#include <stdint.h>

static int InitializeDormantWorker(ExecdWorker* worker, ExecdWorkerCleanupBatch* cleanup)
{
    ExecdWorkerInstanceIdentity instance = {0};
    const int pid = getpid();

    if (pid <= 0)
        return 0;

    /*
     * Process-private self-check identity only.  It is never published or
     * accepted as endpoint authority; the engine is terminally drained before
     * this function returns.
     */
    instance.service_identity = UINT64_C(0x44524d4e45584543); /* "DRMNEXEC" */
    instance.instance_generation = 1;
    instance.process.identity = UINT64_C(0x44524d4e50524f43); /* "DRMNPROC" */
    instance.process.pid = (uint64_t)pid;
    instance.published_endpoint_epoch = UINT64_C(0x44524d4e45504348); /* "DRMNEPCH" */
    instance.service_slot = 0;

    if (ExecdWorkerInitialize(worker, &instance, 1) != EXECD_WORKER_OK)
        return 0;
    if (ExecdWorkerBeginDrain(worker, cleanup) != EXECD_WORKER_OK || cleanup->count != 0)
        return 0;
    return ExecdWorkerFinishDrain(worker) == EXECD_WORKER_OK;
}

static void ParkWithoutEndpoint(void)
{
    static const char kBlocked[] = "[execd] dormant: typed SourceImage/LoadPlan KObject transfer unavailable\n";
    (void)write(STDERR_FILENO, kBlocked, sizeof(kBlocked) - 1U);

    // STUB: SYS_SERVICE_ENDPOINT_OP (243) exists, but duet_kobject_type has no
    // sealed SourceImage/LoadPlan KObject kinds (and execd_protocol.h forbids
    // inlining 18 KiB LoadPlans over the 4 KiB frame cap). Keep execd parked
    // DORMANT until those KObject kinds and replay-ledger commits exist.
    duet_park_forever();
}

int main(void)
{
    /* Mutable state cannot live in the native image's single R+X PT_LOAD. */
    ExecdWorker* worker = (ExecdWorker*)duet_vm_alloc_rw(sizeof(ExecdWorker));
    ExecdWorkerCleanupBatch* cleanup = (ExecdWorkerCleanupBatch*)duet_vm_alloc_rw(sizeof(ExecdWorkerCleanupBatch));

    if (worker == (ExecdWorker*)0 || cleanup == (ExecdWorkerCleanupBatch*)0 ||
        !InitializeDormantWorker(worker, cleanup))
        return 71;

    /*
     * DP-23: the worker initialized and is healthy, and SYS_SERVICE_ENDPOINT_OP
     * (243) exists, but typed SourceImage/LoadPlan KObjects do not exist in
     * duet_kobject_type yet, so this process serves nothing. Declare DORMANT,
     * never READY: dependents may start (start order), but Connect is refused
     * until a real endpoint can serve and MARK_READY is earned.
     */
    (void)duet_service_mark_dormant(DUET_SERVICE_READINESS_REASON_DORMANT_INGRESS_UNAVAILABLE);

    /* The self-check is over and nothing reads the worker again. */
    (void)duet_vm_free(worker, sizeof(ExecdWorker));
    (void)duet_vm_free(cleanup, sizeof(ExecdWorkerCleanupBatch));
    ParkWithoutEndpoint();
    return 0;
}
