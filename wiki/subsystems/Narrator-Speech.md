# Narrator Speech

The screen reader reads its captions aloud. This page covers the speech
synthesiser and the task that plays it. What the narrator says, and when, is
on [Compositor and Window Manager](Compositor.md) (accessibility output).

| File | Role |
|---|---|
| `kernel/accessibility/speech_text.cpp`, `speech_rules.h` | Text to phonemes: a word list, letter-to-sound rules, spelling, numbers, symbols |
| `kernel/accessibility/speech_synth.{h,cpp}` | Phonemes to 16 kHz mono PCM: an integer formant synthesiser |
| `kernel/accessibility/speech_output.{h,cpp}` | Which line is spoken, and the worker task that plays it |
| `kernel/i18n/live_ui_hooks.cpp` | Hands each drained utterance to `SpeechSay` |
| `kernel/apps/settings_display.cpp` | Shows the current rate and volume and handles pointer and keyboard adjustments |

The rules, the word list and the engine are our own code; nothing comes from
another speech engine.

## Using it

In **Settings > Display**, press **R** to toggle the screen reader. Scroll to
Language & Accessibility below Aero Studio to see the current percentages.
Click the minus and plus buttons or use these keys anywhere on the Display panel.

| Setting | Decrease | Increase | Range |
|---|---|---|---|
| Narrator rate | D | F | 50–300% of normal speed |
| Narrator volume | C | V | 0–100% |

Each step changes the setting by 10 percentage points for the next line of
speech. At zero volume, captions remain available. The system volume is unchanged.

The shell can also set exact percentages.

```
narrator on
narrator rate 150        # 50..300 percent
narrator volume 60       # 0..100; 0 keeps the captions and is silent
narrator test
```

Rate and volume are saved in `SESSION.CFG` (`a11y.speech_rate`,
`a11y.speech_volume`). The narrator also has its own row in the taskbar's
volume mixer while it is speaking.

## What is spoken, and what cuts it off

- A drain with an audio cue is spoken. A drain without one (a toggle's own
  bookkeeping, self-tests) is not.
- A new line cuts off the current one with a 5 ms fade. Speech is mixed up
  to 70 ms ahead of the hardware on HD Audio, so that is how long the old
  line is still heard. On a USB device it is about as long: up to 40 ms in the
  ring and the 20 to 30 ms that are already queued on the bus.
- An ordinary line does not cut off an alert (assertive): it waits, and only
  the newest one is kept. An alert cuts off everything, another alert too.
- `UiClearNarrationCaption` (lock, logout) and turning the narrator off stop
  the voice, empty the queue and wipe the text.
- While the login gate is up nothing is spoken or queued. The worker checks
  this every 10 ms, so every way of locking the screen silences it, also those
  that do not clear the caption.
- A window that comes to the front is announced, unless the application has
  already named something more exact in it (the selected row in Files).
- Secret text never gets here: the narrator masks it before it is queued.

## The worker

`SpeechSay` copies the text into a queue of 8 lines under a leaf spinlock and
returns, so it is safe under `CompositorLock()`. The first line creates the
`narrator-speech` task. The task synthesises 10 ms at a time, up-samples to
48 kHz stereo and mixes through its own producer slot
(`WritePcmProducer`, see [Audio](../drivers/Audio.md)).

HD Audio loops over its ring for ever, so each line is followed by one ring of
silence. A line that comes in meanwhile is played first; the ring counts as
silent only when all of it was overwritten. A USB device needs none: it plays
silence when its ring is empty. The task sleeps while its own lead in the USB
ring is long enough, and the backend takes only what fits.

Two seconds after the last line the task releases its slot, stops the HD Audio
stream if no other producer is left, and sleeps on its wait queue. Until the
first spoken line there is no task at all. After that a narrator that is off
leaves the parked task and its kernel stack behind, but no DMA and no interrupt
of its own.

Without an audio device, or when the device takes nothing for half a second,
the line is dropped and the captions go on.

## Known limits

- English only. Other languages are read with English rules; text outside the
  Latin alphabet is announced as "unreadable text".
- The voice is plainly synthetic. As a yardstick, the speech recogniser built
  into Windows picks the right one of 60 interface phrases every time, and
  transcribes 23 of the 60 word for word without being given the list.
- A USB device that does not run at 48 kHz plays speech at the wrong pitch and
  speed: the backend does not convert what programs mix.
- Not tried on an HDMI output, nor on real USB or HD Audio hardware.
- Silent at the login screen, which is not in the accessibility tree.
- No braille and no serial output.

## Tests

- `tests/host/test_lg_apps_settings_keys.cpp` covers shortcut routing and the
  rate and volume limits. The Display boot self-test clicks all four buttons
  at maximum scroll and checks that a second release has no effect.
- `tests/host/test_speech_synth.cpp`: pronunciation, length, no clipping, the
  spectrum of each class of sound, cut-offs, which line is spoken, and the
  connection to the live hooks.
- `tests/host/test_speech_usb_output.cpp`: the worker task itself on the real
  USB ring and HD Audio driver with a simulated device: the whole line is heard
  once and in order, a new line cuts in, a stuck USB device is given up, and the
  looping HD Audio ring falls silent.
- `[ime-a11y-hooks-selftest]` renders one phrase in the kernel and compares it
  with the hash the host test pins (`kSpeechSelfTestHash`). A deliberate change
  to the rules or the engine changes the hash; the host test prints the new one.
- To hear it in QEMU, record with `-audiodev wav,id=snd,path=<file>,out.frequency=48000`.
  The file grows only while the stream runs, so pauses are shorter in it. On a
  busy host QEMU's codec now and then drops its whole 8192-byte buffer, and a
  piece of 42.7 ms is missing from the recording. That is not the narrator: when
  the worker itself is late, it logs "speech fell behind the hardware" (Debug).
  For a USB device use `-device usb-audio,audiodev=snd,bus=<xhci>` instead of the
  HD Audio pair. On a busy host its driver may take it offline ("isoch playback
  batch overdue"), and the narrator then has captions only.
