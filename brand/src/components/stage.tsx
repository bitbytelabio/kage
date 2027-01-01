import type { ReactNode } from "react";
import { Easing, interpolate } from "remotion";
import { Defs } from "../art/defs";
import { inkGround, rng, splatter } from "../art/geometry";
import { cjkFont, monoFont, tagFont } from "../fonts";
import { PALETTE } from "../palette";

export const ease = Easing.bezier(0.16, 1, 0.3, 1);
export const easeInOut = Easing.bezier(0.65, 0, 0.35, 1);
export const TAU = 2 * Math.PI;

/** Eased `from`→`to` over `[start, start + duration]`, clamped on both sides. */
export function tween(f: number, start: number, duration: number, from = 0, to = 1, easing = ease): number {
  return interpolate(f, [start, start + duration], [from, to], {
    easing,
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
}

/** Deterministic rough polygon clip-path so HTML panels get hand-torn edges with razor-sharp text. */
export function tornRectClip(seed: number, edgePct = 0.55, stepsX = 16, stepsY = 10): string {
  const rand = rng(seed);
  const pts: string[] = [];
  const j = () => (rand() - 0.5) * 2 * edgePct;
  const pct = (n: number) => `${Math.max(0, Math.min(100, Math.round(n * 100) / 100))}%`;

  for (let i = 0; i <= stepsX; i++) pts.push(`${pct((i / stepsX) * 100)} ${pct(edgePct + j())}`);
  for (let i = 1; i <= stepsY; i++) pts.push(`${pct(100 - edgePct + j())} ${pct((i / stepsY) * 100)}`);
  for (let i = stepsX - 1; i >= 0; i--) pts.push(`${pct((i / stepsX) * 100)} ${pct(100 - edgePct + j())}`);
  for (let i = stepsY - 1; i >= 1; i--) pts.push(`${pct(edgePct + j())} ${pct((i / stepsY) * 100)}`);
  return `polygon(${pts.join(", ")})`;
}

const STAGE_GROUND = inkGround(-20, 1940, 1300, (x) => 990 - 170 * (x / 1920), 17);
const STAGE_SPLATS = [
  ...splatter(41, 5, { x: 40, y: 120, w: 220, h: 260 }),
  ...splatter(42, 5, { x: 1680, y: 100, w: 220, h: 260 }),
  ...splatter(43, 4, { x: 1500, y: 740, w: 320, h: 160 }),
];
const STAGE_DROPS = splatter(44, 6, { x: 120, y: 950, w: 800, h: 90 });

/**
 * Full-bleed paper/ink backdrop that hosts the single `<Defs />` for a composition.
 * `mode="ink"` flips the ground to deep ink with a torn red-paper slash for terminal-heavy scenes.
 */
export function PaperBackdrop(props: {
  width: number;
  height: number;
  mode?: "paper" | "ink";
  grain?: boolean;
  splat?: number;
  groundShift?: number;
  children?: ReactNode;
}) {
  const mode = props.mode ?? "paper";
  const splat = props.splat ?? 1;
  const shift = props.groundShift ?? 0;

  return (
    <div style={{ position: "relative", width: props.width, height: props.height, overflow: "hidden", background: PALETTE.ink }}>
      <svg
        viewBox="0 0 1920 1080"
        preserveAspectRatio="xMidYMid slice"
        width="100%"
        height="100%"
        style={{ position: "absolute", inset: 0, display: "block" }}
      >
        <Defs />
        {mode === "paper" ? (
          <>
            <rect width={1920} height={1080} fill="url(#kage-paper)" />
            <g filter="url(#kage-rough)">
              {STAGE_SPLATS.map((p, i) => (
                <circle key={i} cx={p.x} cy={p.y} r={p.r * splat} fill={PALETTE.ink} />
              ))}
            </g>
            <g transform={`translate(0 ${shift})`} filter="url(#kage-rough)">
              <path d={STAGE_GROUND} fill={PALETTE.ink} />
              {STAGE_DROPS.map((p, i) => (
                <circle key={i} cx={p.x} cy={p.y} r={p.r * splat} fill={PALETTE.paper} />
              ))}
            </g>
          </>
        ) : (
          <>
            <rect width={1920} height={1080} fill={PALETTE.ink} />
            {/* Hand-torn red paper header slash and bottom edge keep the brand unmistakable in dark scenes. */}
            <g filter="url(#kage-rough)">
              {/* Torn red corner slashes frame the composition without crossing behind the headline text. */}
              <polygon points="-30,-20 430,-20 265,64 -30,84" fill={PALETTE.paper} opacity={0.94} />
              <polygon points="1610,1100 1950,915 1950,1100" fill={PALETTE.paperDark} opacity={0.9} />
              {STAGE_SPLATS.slice(0, 8).map((p, i) => (
                <circle key={i} cx={p.x} cy={p.y} r={p.r * 0.7} fill={PALETTE.paperDark} opacity={0.45} />
              ))}
            </g>
          </>
        )}
        {props.grain === false ? null : (
          <rect width={1920} height={1080} filter="url(#kage-grain)" opacity={mode === "paper" ? 0.36 : 0.16} />
        )}
      </svg>
      <div style={{ position: "absolute", inset: 0 }}>{props.children}</div>
    </div>
  );
}

/** Chapter label and concise scene headline rendered crisp without bounce. */
export function SceneHeader(props: {
  eyebrow: string;
  headline: string;
  rightNote?: string;
  progress: number;
  tone?: "onInk" | "onPaper";
}) {
  const onPaper = props.tone === "onPaper";
  const y = (1 - props.progress) * 18;
  return (
    <div
      style={{
        display: "flex",
        alignItems: "flex-end",
        justifyContent: "space-between",
        gap: 32,
        opacity: props.progress,
        transform: `translateY(${y}px)`,
      }}
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <span
            style={{
              fontFamily: cjkFont,
              fontSize: 28,
              lineHeight: 1,
              color: onPaper ? PALETTE.ink : PALETTE.chalk,
            }}
          >
            影
          </span>
          <span
            style={{
              fontFamily: monoFont,
              fontWeight: 700,
              fontSize: 18,
              letterSpacing: "0.14em",
              textTransform: "uppercase",
              color: onPaper ? PALETTE.tag : PALETTE.ink,
              background: onPaper ? "transparent" : PALETTE.chalk,
              padding: onPaper ? 0 : "4px 12px",
              clipPath: onPaper ? undefined : tornRectClip(91, 4, 8, 3),
            }}
          >
            {props.eyebrow}
          </span>
        </div>
        <div
          style={{
            fontFamily: tagFont,
            fontSize: 58,
            lineHeight: 1.05,
            letterSpacing: "0.015em",
            color: onPaper ? PALETTE.ink : PALETTE.chalk,
          }}
        >
          {props.headline}
        </div>
      </div>
      {props.rightNote ? (
        <div
          style={{
            fontFamily: monoFont,
            fontWeight: 600,
            fontSize: 20,
            color: onPaper ? PALETTE.ink : PALETTE.muted,
            paddingBottom: 10,
            whiteSpace: "nowrap",
          }}
        >
          {props.rightNote}
        </div>
      ) : null}
    </div>
  );
}

/**
 * Diagonal rough ink wipe covering the frame at `t = 0.5` so scene swaps tear across like silk-screened paper.
 * Renders nothing outside `(0, 1)`.
 */
export function TornWipe(props: { t: number; seed?: number }) {
  const { t } = props;
  if (t <= 0 || t >= 1) return null;

  const rand = rng(props.seed ?? 77);
  const teeth = 14;
  const pts: string[] = [];
  for (let i = 0; i <= teeth; i++) {
    const y = (i / teeth) * 100;
    const j = (rand() - 0.5) * 4.5;
    pts.push(`${j}% ${y}%`);
  }
  for (let i = teeth; i >= 0; i--) {
    const y = (i / teeth) * 100;
    const j = (rand() - 0.5) * 4.5;
    pts.push(`${100 + j}% ${y}%`);
  }

  // Sweeps completely across: -115% -> 0% -> +115%
  const x = t < 0.5 ? interpolate(t, [0, 0.5], [-115, 0], { easing: easeInOut }) : interpolate(t, [0.5, 1], [0, 115], { easing: easeInOut });
  return (
    <div style={{ position: "absolute", inset: 0, pointerEvents: "none", overflow: "hidden", zIndex: 50 }}>
      <div
        style={{
          position: "absolute",
          top: -40,
          bottom: -40,
          left: "-12%",
          right: "-12%",
          transform: `translateX(${x}%) skewX(-6deg)`,
          background: PALETTE.paper,
          clipPath: `polygon(${pts.join(", ")})`,
        }}
      />
      <div
        style={{
          position: "absolute",
          top: -40,
          bottom: -40,
          left: "-9%",
          right: "-9%",
          transform: `translateX(${x}%) skewX(-6deg)`,
          background: PALETTE.ink,
          clipPath: `polygon(${pts.join(", ")})`,
        }}
      />
    </div>
  );
}

/** Convenience wrapper that fires a `TornWipe` centered on a scene boundary frame. */
export function BoundaryWipe(props: { frame: number; at: number; halfWidth?: number; seed?: number }) {
  const hw = props.halfWidth ?? 8;
  const t = (props.frame - (props.at - hw)) / (hw * 2);
  return <TornWipe t={t} seed={props.seed} />;
}

