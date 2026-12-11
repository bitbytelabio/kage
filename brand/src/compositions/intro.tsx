import { AbsoluteFill, Easing, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { Backdrop } from "../backdrop";
import { FINAL, Lockup, type LockupState } from "../lockup";

const ease = Easing.bezier(0.16, 1, 0.3, 1);
const sweep = Easing.bezier(0.45, 0, 0.2, 1);

/** Eased `from`→`to` over [start, start + duration], clamped on both sides. */
function tween(f: number, start: number, duration: number, from = 0, to = 1, easing = ease) {
  return interpolate(f, [start, start + duration], [from, to], {
    easing,
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
}

/**
 * 5 s intro: the lamp swings from left to right, so the shadow swings with it; KAGE rises letter by letter
 * out of its own shadow, the K-Shadow monogram enters and splits along its diagonal intercept cut, then 影
 * and the tagline settle. Traffic keeps scrolling through the shadow. Scales to any 16:9 size.
 */
export function Intro() {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();

  const pop = (start: number) => (f < start ? 0 : spring({ frame: f - start, fps, config: { damping: 14 } }));
  const lamp = tween(f, 0, 100, 0, 1, sweep);

  const state: LockupState = {
    rise: FINAL.rise.map((_, i) => tween(f, 16 + 7 * i, 30)),
    skew: interpolate(lamp, [0, 1], [42, FINAL.skew]),
    length: interpolate(lamp, [0, 0.5, 1], [0.9, 0.45, FINAL.length]),
    scroll: f * 0.9,
    mark: { enter: tween(f, 40, 22), split: pop(60) },
    title: tween(f, 92, 20),
    floor: tween(f, 0, 24),
  };

  return (
    <AbsoluteFill>
      <Backdrop opacity={tween(f, 0, 24)} lampX={interpolate(lamp, [0, 1], [12, 88])} />
      <Lockup state={state} />
    </AbsoluteFill>
  );
}
