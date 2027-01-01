import type { ReactNode } from "react";
import { cjkFont, monoFont } from "../fonts";
import { PALETTE } from "../palette";
import { tornRectClip } from "./stage";

/**
 * Deterministic human-rhythm typing: slower on the first words and punctuation, faster across flags and paths.
 * Returns the visible substring and whether typing is still active.
 */
export function typedSlice(text: string, frame: number, startFrame: number, endFrame: number): { shown: string; active: boolean; done: boolean } {
  if (frame < startFrame) return { shown: "", active: false, done: false };
  if (frame >= endFrame) return { shown: text, active: false, done: true };

  const progress = (frame - startFrame) / Math.max(1, endFrame - startFrame);
  // Slight acceleration across the command so it feels typed with momentum.
  const curved = Math.pow(progress, 0.88);
  const count = Math.min(text.length, Math.max(1, Math.floor(curved * text.length)));
  return { shown: text.slice(0, count), active: true, done: count >= text.length };
}

/** Solid blinking terminal block cursor. */
export function Cursor(props: { frame: number; visible: boolean }) {
  if (!props.visible) return null;
  const on = Math.floor(props.frame / 9) % 2 === 0;
  return (
    <span
      style={{
        display: "inline-block",
        width: "0.55em",
        height: "1.08em",
        marginLeft: 2,
        verticalAlign: "-0.15em",
        background: on ? PALETTE.chalk : "transparent",
      }}
    />
  );
}

/** Colors a shell command line strictly within the Kage palette (chalk commands, warm flags, blood prompt). */
export function ShellTokens(props: { text: string; prompt?: string }) {
  const parts = props.text.split(/(\s+)/);
  let seenCmd = false;
  return (
    <>
      <span style={{ color: PALETTE.blood, fontWeight: 700, marginRight: 10 }}>{props.prompt ?? "$"}</span>
      {parts.map((tok, i) => {
        if (/^\s+$/.test(tok)) return <span key={i}>{tok}</span>;
        if (tok === "|" || tok === ">") {
          return (
            <span key={i} style={{ color: PALETTE.blood }}>
              {tok}
            </span>
          );
        }
        if (!seenCmd) {
          seenCmd = true;
          return (
            <span key={i} style={{ color: PALETTE.chalk, fontWeight: 700 }}>
              {tok}
            </span>
          );
        }
        if (tok.startsWith("-")) {
          return (
            <span key={i} style={{ color: "#dfb9a5", fontWeight: 600 }}>
              {tok}
            </span>
          );
        }
        if (tok.startsWith("'") || tok.startsWith('"') || tok.includes("$(") || tok.endsWith(")")) {
          return (
            <span key={i} style={{ color: "#e8cfc0" }}>
              {tok}
            </span>
          );
        }
        if (tok.startsWith("http://") || tok.startsWith("https://")) {
          return (
            <span key={i} style={{ color: PALETTE.chalk }}>
              {tok}
            </span>
          );
        }
        return (
          <span key={i} style={{ color: "#cfc6bf" }}>
            {tok}
          </span>
        );
      })}
    </>
  );
}

/**
 * Hand-framed dark ink terminal panel in JetBrains Mono.
 * Uses a torn outer paper/chalk rim around an unwarped inner pane so text stays razor sharp.
 */
export function TerminalFrame(props: {
  title?: string;
  badge?: string;
  seed?: number;
  width?: number | string;
  height?: number | string;
  fontSize?: number;
  padding?: string;
  children: ReactNode;
}) {
  const fontSize = props.fontSize ?? 22;
  const seed = props.seed ?? 19;
  return (
    <div
      style={{
        position: "relative",
        width: props.width ?? "100%",
        height: props.height,
        padding: 3,
        background: "#3a2e2b",
        clipPath: tornRectClip(seed, 0.35, 18, 12),
        boxSizing: "border-box",
      }}
    >
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          width: "100%",
          height: "100%",
          background: "#161313",
          clipPath: tornRectClip(seed + 1, 0.25, 18, 12),
          boxSizing: "border-box",
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "10px 20px",
            background: "#201b1a",
            borderBottom: "2px solid #2e2523",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <span style={{ display: "inline-block", width: 10, height: 10, background: PALETTE.paper }} />
            <span
              style={{
                fontFamily: monoFont,
                fontWeight: 600,
                fontSize: 16,
                letterSpacing: "0.06em",
                color: "#c8bdb6",
              }}
            >
              {props.title ?? "kage · zsh"}
            </span>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            {props.badge ? (
              <span
                style={{
                  fontFamily: monoFont,
                  fontWeight: 700,
                  fontSize: 13,
                  letterSpacing: "0.1em",
                  color: PALETTE.chalk,
                  background: PALETTE.paperDark,
                  padding: "2px 8px",
                }}
              >
                {props.badge}
              </span>
            ) : null}
            <span style={{ fontFamily: cjkFont, fontSize: 18, color: PALETTE.muted, lineHeight: 1 }}>影</span>
          </div>
        </div>
        <div
          style={{
            flex: 1,
            padding: props.padding ?? "22px 26px",
            fontFamily: monoFont,
            fontSize,
            lineHeight: 1.55,
            color: PALETTE.chalk,
            overflow: "hidden",
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          {props.children}
        </div>
      </div>
    </div>
  );
}

/** Highlighted single-line or wrapped terminal NDJSON output row. */
export function JsonRowLine(props: {
  id: string;
  method: string;
  status: string;
  url: string;
  len: number;
  highlight?: boolean;
  compact?: boolean;
}) {
  const err = Number(props.status) >= 400;
  return (
    <div
      style={{
        display: "flex",
        alignItems: "baseline",
        whiteSpace: "nowrap",
        overflow: "hidden",
        padding: "2px 8px",
        marginLeft: -8,
        marginRight: -8,
        background: props.highlight ? "#471a15" : "transparent",
        borderLeft: props.highlight ? `4px solid ${PALETTE.blood}` : "4px solid transparent",
      }}
    >
      <span style={{ color: "#8c817c" }}>{'{"id":"'}</span>
      <span style={{ color: "#d8cfc8" }}>{props.id}</span>
      <span style={{ color: "#8c817c" }}>{'","m":"'}</span>
      <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{props.method}</span>
      <span style={{ color: "#8c817c" }}>{'","url":"'}</span>
      <span style={{ color: "#b9afa9" }}>{props.compact ? props.url : `https://${props.url}`}</span>
      <span style={{ color: "#8c817c" }}>{'","s":'}</span>
      <span style={{ color: err ? PALETTE.blood : PALETTE.chalk, fontWeight: err ? 700 : 600 }}>{props.status}</span>
      {props.compact ? null : (
        <>
          <span style={{ color: "#8c817c" }}>{',"len":'}</span>
          <span style={{ color: "#b9afa9" }}>{props.len}</span>
        </>
      )}
      <span style={{ color: "#8c817c" }}>{"}"}</span>
    </div>
  );
}
