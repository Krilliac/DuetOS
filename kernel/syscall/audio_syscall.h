#pragma once

#include "util/types.h"

/*
 * DuetOS — audio-family syscall handlers, v0.
 *
 * Extracted from kernel/syscall/syscall.cpp so the dispatche
 * switch stays a thin router and the audio backend / HDA glue
 * lives in one file with its includes (mirrors the
 * time_syscall.{h,cpp} split precedent — no ABI change).
 *
 * Syscalls covered:
 *   SYS_AUDIO_DEVICE_INFO (198) — HDA playback/capture presence,
 *                                 canonical 48k/stereo/16-bit caps,
 *                                 and live DMA stream positions (ops 0..9),
 *                                 queue level of one stream (op 10)
 *   SYS_AUDIO_WRITE       (210) — bounded-copy user PCM into the
 *                                 in-kernel multi-producer mixer ring + RUN
 *   SYS_AUDIO_READ        (235) — bounded-copy captured PCM from the
 *                                 in-kernel HDA capture ring to userland
 *
 * Each handler consumes a `TrapFrame*` and writes its result to
 * `frame->rax` (same contract as the inlined switch arms).
 *
 * Context: kernel, syscall gate (IRQ-off). SYS_AUDIO_WRITE /
 * SYS_AUDIO_READ copy via mm::CopyFromUser / mm::CopyToUser in
 * stack-sized chunks; bounded.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::core
{

/// True iff the calling process holds kCapAudioCapture (may record from the mic).
bool CallerMayCaptureAudio();

void DoAudioDeviceInfo(arch::TrapFrame* frame);
void DoAudioWrite(arch::TrapFrame* frame);
void DoAudioRead(arch::TrapFrame* frame);

} // namespace duetos::core
