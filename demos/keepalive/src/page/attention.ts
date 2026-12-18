import { TURN_WARNING_MS } from "../policy.ts";

// consume the warning even when muted; enabling sound later must not replay it.
export function turnWarning() {
  let warnedRun: string | undefined;
  let nextMinute = Infinity;
  return (run: string, endsAt: number, now: number) => {
    const remaining = endsAt - now;
    if (remaining <= 0 || remaining > TURN_WARNING_MS) return false;
    if (run !== warnedRun) {
      warnedRun = run;
      nextMinute = Infinity;
    }
    const minute = Math.ceil(remaining / 60_000);
    if (minute >= nextMinute) return false;
    nextMinute = minute;
    // tolerate a late tick without playing warnings missed in a suspended tab.
    return minute * 60_000 - remaining < 5_000;
  };
}

export function turnSounds() {
  let audio: AudioContext;
  try {
    // create and resume on a click so playback later can use the same context.
    audio = new AudioContext();
  } catch {
    return undefined;
  }
  void audio.resume().catch(() => {});
  return {
    play(cue: "invitation" | "warning") {
      if ((cue === "invitation" && !document.hidden) || audio.state !== "running") return;
      const at = audio.currentTime;
      // two soft, rising modem notes and a short warble.
      const notes =
        cue === "warning"
          ? ([
              [0, 0.25, 660, 660, "sine"],
              [0.32, 0.35, 523, 523, "sine"],
            ] as const)
          : ([
              [0, 0.16, 540, 790, "sine"],
              [0.21, 0.18, 910, 1_260, "triangle"],
              [0.43, 0.29, 1_420, 980, "triangle"],
            ] as const);
      for (const [delay, duration, from, to, type] of notes) {
        const start = at + delay;
        const end = start + duration;
        const oscillator = audio.createOscillator();
        const volume = audio.createGain();
        oscillator.type = type;
        oscillator.frequency.setValueAtTime(from, start);
        oscillator.frequency.exponentialRampToValueAtTime(to, end);
        volume.gain.setValueAtTime(0, start);
        volume.gain.linearRampToValueAtTime(0.035, start + 0.025);
        volume.gain.linearRampToValueAtTime(0, end);
        oscillator.connect(volume);
        volume.connect(audio.destination);
        oscillator.onended = () => {
          oscillator.disconnect();
          volume.disconnect();
        };
        oscillator.start(start);
        oscillator.stop(end);
      }
    },
    close() {
      void audio.close().catch(() => {});
    },
  };
}
