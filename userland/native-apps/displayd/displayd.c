#include "display_engine.h"

#include "duet/service_control.h"
#include "duet/syscall.h"
#include "unistd.h"

#include <stdint.h>

static int InitializeDormantEngine(DisplaydEngine* engine)
{
    DisplaydEngineInstanceIdentity instance = {0};
    const int pid = getpid();

    if (pid <= 0)
        return 0;

    /*
     * Process-private self-check identity only.  No endpoint or DisplayMaster
     * lease is asserted, and the engine is terminally drained before return.
     */
    instance.service_identity = DISPLAYD_ENGINE_SERVICE_IDENTITY;
    instance.instance_generation = 1;
    instance.process.identity = UINT64_C(0x44524d4e50524f43); /* "DRMNPROC" */
    instance.process.pid = (uint64_t)pid;
    instance.published_endpoint_epoch = UINT64_C(0x44524d4e45504348); /* "DRMNEPCH" */
    instance.service_slot = 0;

    if (DisplaydEngineInitialize(engine, &instance, 1, 1, 1) != DISPLAYD_ENGINE_OK)
        return 0;
    if (DisplaydEngineBeginDrain(engine) != DISPLAYD_ENGINE_OK)
        return 0;
    return DisplaydEngineFinishDrain(engine) == DISPLAYD_ENGINE_OK;
}

static void ParkWithoutEndpoint(void)
{
    static const char kBlocked[] =
        "[displayd] dormant: DisplayMaster lease and surface/input KObject transfer unavailable\n";
    (void)write(STDERR_FILENO, kBlocked, sizeof(kBlocked) - 1U);

    // STUB: SYS_SERVICE_ENDPOINT_OP (243) exists, but the native ABI has no
    // revocable DisplayMaster lease or surface/input KObject transfer yet.
    // Keep displayd parked DORMANT until those kernel surfaces exist.
    duet_park_forever();
}

int main(void)
{
    /* Mutable state cannot live in the native image's single R+X PT_LOAD. */
    DisplaydEngine* engine = (DisplaydEngine*)duet_vm_alloc_rw(sizeof(DisplaydEngine));

    if (engine == (DisplaydEngine*)0 || !InitializeDormantEngine(engine))
        return 72;

    /*
     * DP-23: the engine initialized and is healthy, and SYS_SERVICE_ENDPOINT_OP
     * (243) exists, but the revocable DisplayMaster lease and surface/input
     * KObject transfer displayd needs do not exist yet, so this process serves
     * nothing. Declare DORMANT, never READY: dependents may start (start
     * order), but Connect is refused until a real endpoint can serve and
     * MARK_READY is earned.
     */
    (void)duet_service_mark_dormant(DUET_SERVICE_READINESS_REASON_DORMANT_INGRESS_UNAVAILABLE);

    /* The self-check is over and nothing reads the engine again. */
    (void)duet_vm_free(engine, sizeof(DisplaydEngine));
    ParkWithoutEndpoint();
    return 0;
}
