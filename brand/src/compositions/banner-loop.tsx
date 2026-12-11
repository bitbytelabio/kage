import { AbsoluteFill, useCurrentFrame, useVideoConfig } from "remotion";
import { Backdrop } from "../backdrop";
import { FINAL, Lockup, SCROLL_PERIOD } from "../lockup";

/**
 * Seamless README banner loop: the lamp swings like a pendulum, so the cast shadows sway and stretch; the
 * chevron and its clones pulse forward in a trailing wave; a packet runs along the floor while the captured
 * traffic scrolls through the shadow. Every motion completes a whole number of cycles in the composition.
 */
export function BannerLoop() {
  const f = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();
  const t = f / durationInFrames;
  const swing = Math.sin(2 * Math.PI * t);
  // A wave every half loop: the front chevron leads, each clone follows a beat later.
  const wave = (lag: number) => 0.6 * Math.max(0, Math.sin(4 * Math.PI * t - lag)) ** 3;

  return (
    <AbsoluteFill>
      <Backdrop />
      <Lockup
        state={{
          ...FINAL,
          skew: FINAL.skew + 13 * swing,
          length: FINAL.length + 0.1 * Math.cos(2 * Math.PI * t),
          scroll: t * SCROLL_PERIOD,
          mark: { enter: 1, split: [1, 1], nudge: [wave(0), wave(0.7), wave(1.4)] },
          pulse: t,
        }}
      />
    </AbsoluteFill>
  );
}
