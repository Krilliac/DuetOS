/* The DirectSound half of test_gwa_two_dlls (its own source file, because each
 * DLL has its own copy of duet_audio_engine.h). */
#ifndef DUETOS_TESTS_GWA_TWO_DLLS_H
#define DUETOS_TESTS_GWA_TWO_DLLS_H

/* A 48 kHz stereo buffer of `ms` milliseconds, every sample `value`. */
void* two_dlls_ds_play(unsigned ms, short value, int looping);
int two_dlls_ds_playing(void* buffer);
void two_dlls_ds_free(void* buffer);

#endif
