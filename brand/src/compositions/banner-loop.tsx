import { useCurrentFrame, useVideoConfig } from "remotion";
import { ART_FINAL } from "../art/mascot";
import { SCENE_FINAL, SCROLL_PERIOD, Scene } from "../scene";

const TAU = 2 * Math.PI;

/**
 * Seamless README banner loop: the scarf flutters, the ninja blinks once and the captured traffic scrolls.
 * Every motion completes a whole number of cycles in the composition.
 */
export function BannerLoop() {
  const f = useCurrentFrame();
  const { durationInFrames } = useVideoConfig();
  const t = f / durationInFrames;
  return (
    <Scene
      s={{
        ...SCENE_FINAL,
        art: { ...ART_FINAL, wind: TAU * 3 * t, blink: Math.max(0, 1 - Math.abs(f - 88) / 4) },
        scroll: t * SCROLL_PERIOD,
      }}
    />
  );
}
