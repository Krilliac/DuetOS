/*
 * power_smoke — exercise power-management / system-state APIs.
 *
 *   GetSystemPowerStatus
 *   SetThreadExecutionState
 *   IsSystemResumeAutomatic
 *   PowerSettingRegisterNotification (skipped — needs window)
 *
 * v0: no battery / power events on QEMU emulator.
 * Smoke value = "doesn't trap when laptop power code path runs".
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[power_smoke] starting\r\n");

    SYSTEM_POWER_STATUS sps = {0};
    BOOL ok = GetSystemPowerStatus(&sps);
    SmokeOut("[power_smoke] GetSystemPowerStatus= ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    /* SetThreadExecutionState(ES_CONTINUOUS) — keep alive. */
    EXECUTION_STATE prev = SetThreadExecutionState(ES_CONTINUOUS);
    SmokeOut("[power_smoke] SetThreadExecutionState = ");
    SmokeExpect(prev != 0, "PASS\r\n", "FAIL\r\n");

    BOOL resume = IsSystemResumeAutomatic();
    SmokeOut("[power_smoke] IsSystemResumeAutomatic = ");
    /* Should be FALSE (we're not waking from sleep). */
    SmokeExpect(!resume, "PASS (FALSE, as expected)\r\n", "FAIL\r\n");

    SmokeOut("[power_smoke] done\r\n");
    SmokeFinish("ring3-power-smoke");
}
