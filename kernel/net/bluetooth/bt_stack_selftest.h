#pragma once

/*
 * DuetOS — Bluetooth Upper-Stack Boot Self-Test
 *          (L2CAP Channel Mux, RFCOMM, ATT/GATT + HOGP Discovery, A2DP/AVDTP + SBC).
 *
 * Pure in-kernel loopback self-test requiring no hardware controller.
 * Emits `[bt-upper-selftest] PASS (...)` lines to COM1.
 */

namespace duetos::net::bluetooth
{

void BtUpperStackSelfTest();

} // namespace duetos::net::bluetooth
