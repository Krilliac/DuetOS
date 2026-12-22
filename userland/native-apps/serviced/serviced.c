#include "supervisor.h"

#include "duet/service_control.h"
#include "duet/syscall.h"
#include "unistd.h"

#include <stdint.h>

/*
 * This manifest is a process-private dormant engine fixture, not the
 * authenticated boot manifest.  Its single non-autostart row keeps the policy
 * engine in a valid, non-reconciled state without requesting a lifecycle
 * transition.  The future endpoint adapter must replace it with the exact
 * kernel-attested manifest before serviced can own desired state.
 */
static const ServicedSupervisorManifest kDormantManifest = {
    .manifest_identity = UINT64_C(0x44524d4e54535631), /* "DRMNTSV1" */
    .manifest_generation = 1,
    .service_count = 1,
    .services = {{.service_identity = UINT64_C(0x44524d4e53564331), /* "DRMNSVC1" */
                  .service_slot = 0,
                  .restart_policy = SERVICED_RESTART_NEVER,
                  .autostart = 0}}};

static void ParkWithoutEndpoint(void)
{
    static const char kBlocked[] =
        "[serviced] dormant: authenticated LifecycleBroker snapshot/event ingress unavailable\n";
    (void)write(STDERR_FILENO, kBlocked, sizeof(kBlocked) - 1U);

    // STUB: SYS_SERVICE_ENDPOINT_OP (243) exists, but the native ABI has no
    // authenticated LifecycleBroker manifest-snapshot/event/reconcile ingress
    // yet. Parking keeps a premature launch fail-closed without creating a
    // supervisor restart loop.
    duet_park_forever();
}

int main(void)
{
    /* Mutable state cannot live in the native image's single R+X PT_LOAD. */
    ServicedSupervisor* supervisor = (ServicedSupervisor*)duet_vm_alloc_rw(sizeof(ServicedSupervisor));

    if (supervisor == (ServicedSupervisor*)0 ||
        ServicedSupervisorInitialize(supervisor, &kDormantManifest) != SERVICED_SUPERVISOR_OK)
        return 70;

    /*
     * DP-23: the engine initialized and is healthy, and SYS_SERVICE_ENDPOINT_OP
     * (243) exists, but the authenticated LifecycleBroker snapshot/event
     * ingress serviced needs does not exist yet, so this process serves
     * nothing. Declare DORMANT, never READY: dependents may start (start
     * order), but Connect is refused until a real endpoint can serve and
     * MARK_READY is earned.
     */
    (void)duet_service_mark_dormant(DUET_SERVICE_READINESS_REASON_DORMANT_INGRESS_UNAVAILABLE);

    /* The self-check is over and nothing reads the supervisor again. */
    (void)duet_vm_free(supervisor, sizeof(ServicedSupervisor));
    ParkWithoutEndpoint();
    return 0;
}
