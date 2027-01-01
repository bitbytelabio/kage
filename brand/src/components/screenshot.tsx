import { getStaticFiles, Img, staticFile } from "remotion";
import { cjkFont, monoFont } from "../fonts";
import { PALETTE } from "../palette";
import { SCREENSHOT_META, type ScreenshotName } from "../screenshots";
import { tornRectClip } from "./stage";

/**
 * Framed 16:10 desktop app screenshot. Automatically displays `docs/images/<name>` once
 * `scripts/sync-screenshots.ts` copies it into `public/screenshots/`; otherwise renders a
 * high-contrast placeholder naming the expected file path.
 */
export function DesktopShot(props: {
  name: ScreenshotName;
  width: number;
  seed?: number;
  statusTag?: string;
}) {
  const { name, width } = props;
  const meta = SCREENSHOT_META[name];
  const staticPath = `screenshots/${name}`;
  const exists = getStaticFiles().some((f) => f.name === staticPath);
  const seed = props.seed ?? 53;

  return (
    <div
      style={{
        width,
        padding: 4,
        background: "#443632",
        clipPath: tornRectClip(seed, 0.3, 18, 12),
        boxSizing: "border-box",
      }}
    >
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          width: "100%",
          background: "#171414",
          clipPath: tornRectClip(seed + 1, 0.22, 18, 12),
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "9px 18px",
            background: "#221d1c",
            borderBottom: "2px solid #302724",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontFamily: cjkFont, fontSize: 18, color: PALETTE.paper, lineHeight: 1 }}>影</span>
            <span style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 15, color: PALETTE.chalk, letterSpacing: "0.06em" }}>
              Kage Desktop
            </span>
            <span style={{ fontFamily: monoFont, fontSize: 14, color: PALETTE.muted }}>— {meta.label}</span>
          </div>
          {props.statusTag ? (
            <span
              style={{
                fontFamily: monoFont,
                fontWeight: 700,
                fontSize: 13,
                color: PALETTE.chalk,
                background: PALETTE.paperDark,
                padding: "2px 10px",
                letterSpacing: "0.06em",
              }}
            >
              {props.statusTag}
            </span>
          ) : (
            <span style={{ fontFamily: monoFont, fontSize: 13, color: PALETTE.dim }}>16:10 · @gui</span>
          )}
        </div>

        <div style={{ position: "relative", width: "100%", aspectRatio: "16 / 10", overflow: "hidden", background: "#1a1616" }}>
          {exists ? (
            <Img src={staticFile(staticPath)} style={{ width: "100%", height: "100%", objectFit: "cover", display: "block" }} />
          ) : (
            <PlaceholderSurface name={name} label={meta.label} caption={meta.caption} />
          )}
        </div>
      </div>
    </div>
  );
}

function PlaceholderSurface(props: { name: ScreenshotName; label: string; caption: string }) {
  const bracket = `2px solid ${PALETTE.paper}`;
  return (
    <div
      style={{
        position: "absolute",
        inset: 0,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 16,
        padding: 40,
        textAlign: "center",
        backgroundImage:
          "repeating-linear-gradient(-45deg, #1d1919 0px, #1d1919 14px, #181414 14px, #181414 28px)",
      }}
    >
      {/* Registration marks at the four corners make the placeholder unmistakable in previews. */}
      <div style={{ position: "absolute", top: 22, left: 22, width: 28, height: 28, borderTop: bracket, borderLeft: bracket }} />
      <div style={{ position: "absolute", top: 22, right: 22, width: 28, height: 28, borderTop: bracket, borderRight: bracket }} />
      <div style={{ position: "absolute", bottom: 22, left: 22, width: 28, height: 28, borderBottom: bracket, borderLeft: bracket }} />
      <div style={{ position: "absolute", bottom: 22, right: 22, width: 28, height: 28, borderBottom: bracket, borderRight: bracket }} />

      <div
        style={{
          fontFamily: monoFont,
          fontWeight: 700,
          fontSize: 15,
          letterSpacing: "0.18em",
          color: PALETTE.chalk,
          background: PALETTE.paperDark,
          padding: "5px 14px",
        }}
      >
        SCREENSHOT PLACEHOLDER · 16:10 · 2× DARK
      </div>
      <div
        style={{
          fontFamily: monoFont,
          fontWeight: 700,
          fontSize: 32,
          color: PALETTE.chalk,
          letterSpacing: "0.02em",
        }}
      >
        docs/images/{props.name}
      </div>
      <div
        style={{
          fontFamily: monoFont,
          fontSize: 18,
          color: "#b7aca6",
          maxWidth: 620,
          lineHeight: 1.45,
        }}
      >
        {props.label}: {props.caption}
      </div>
    </div>
  );
}
