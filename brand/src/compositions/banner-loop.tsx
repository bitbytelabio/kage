import { AbsoluteFill, useCurrentFrame, useVideoConfig } from "remotion";
import { Backdrop } from "../backdrop";
import { FINAL, Lockup, SCROLL_PERIOD } from "../lockup";

/**
 * Seamless README banner loop: the lamp swings like a pendulum, so the cast shadows sway and stretch; the
 * K-Shadow monogram subtly shears along its diagonal cut; a packet runs along the floor while the captured
 * traffic scrolls through the shadow. Every motion completes a whole number of cycles in the composition.
 */
export function BannerLoop() {
  const f = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();
  const t = f / durationInFrames;
  const swing = Math.sin(2 * Math.PI * t);
  const shear = 0.28 * Math.sin(4 * Math.PI * t);

  return (
    <AbsoluteFill>
      <Backdrop />
      <Lockup
        state={{
          ...FINAL,
          skew: FINAL.skew + 13 * swing,
          length: FINAL.length + 0.1 * Math.cos(2 * Math.PI * t),
          scroll: t * SCROLL_PERIOD,
          mark: { enter: 1, split: 1, drift: shear },
          pulse: t,
        }}
      />
    </AbsoluteFill>
  );
}
