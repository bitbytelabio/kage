import { Easing, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Scene, type SceneState } from "../scene";

const ease = Easing.bezier(0.16, 1, 0.3, 1);
const TAU = 2 * Math.PI;

/** Eased `from`→`to` over [start, start + duration], clamped on both sides. */
function tween(f: number, start: number, duration: number, from = 0, to = 1, easing = ease) {
  return interpolate(f, [start, start + duration], [from, to], {
    easing,
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
}

/**
 * 5 s intro: ink floods up from the ground and splatters across the red paper, the ninja silhouette
 * rises out of it, its scarf snaps out and its white eyes open; then the brush "Kage" slams in, 影 and the
 * tagline settle and the captured traffic starts scrolling. Scales to any 16:9 size.
 */
export function Intro(props: { grain?: boolean }) {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();

  const pop = (start: number) => (f < start ? 0 : spring({ frame: f - start, fps, config: { damping: 13 } }));

  const s: SceneState = {
    ground: tween(f, 0, 28),
    splat: pop(18),
    art: {
      body: tween(f, 24, 30),
      eyes: tween(f, 60, 6),
      blink: 0,
      scarf: pop(56),
      wind: (TAU * f) / 40,
    },
    word: pop(80),
    title: tween(f, 100, 20),
    traffic: tween(f, 108, 20),
    scroll: f * 0.9,
  };

  return <Scene s={s} grain={props.grain} />;
}
