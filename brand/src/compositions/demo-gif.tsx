import { useCurrentFrame } from "remotion";
import { DesktopShot } from "../components/screenshot";
import { BoundaryWipe, PaperBackdrop, SceneHeader, tween } from "../components/stage";
import { Cursor, JsonRowLine, ShellTokens, TerminalFrame, typedSlice } from "../components/terminal";
import { cjkFont, monoFont } from "../fonts";
import { PALETTE } from "../palette";
import { DEMO_DATA, DEMO_ROWS } from "../traffic";

export const DEMO_GIF_DURATION = 300; // 10.0 s at 30 fps (15 fps with --every-nth-frame=2)

/**
 * 10 s seamless README loop (960×540, no paper grain so GIF text stays razor sharp):
 * shell capture → live desktop sync → `kage send --diff` highlight → torn-ink wipe back to frame 0.
 * Layout is authored at 1920×1080 and scaled 0.5× cleanly so typography and components stay identical.
 */
export function DemoGif() {
  const f = useCurrentFrame();

  let scene;
  if (f < 96) scene = <GifCapture f={f} />;
  else if (f < 192) scene = <GifSync f={f - 96} />;
  else scene = <GifDiff f={f - 192} />;

  // Loop-closing wipe bridges frame 299 back into frame 0 cleanly.
  const wrapWipe = f >= 290 ? (f - 290) / 20 : f < 10 ? (f + 10) / 20 : -1;

  return (
    <div style={{ position: "relative", width: 960, height: 540, overflow: "hidden", background: PALETTE.ink }}>
      <div style={{ width: 1920, height: 1080, transform: "scale(0.5)", transformOrigin: "top left", position: "relative" }}>
        {scene}
        <BoundaryWipe frame={f} at={96} halfWidth={7} seed={301} />
        <BoundaryWipe frame={f} at={192} halfWidth={7} seed={302} />
        {wrapWipe >= 0 && wrapWipe <= 1 ? (
          <BoundaryWipe frame={wrapWipe * 14} at={7} halfWidth={7} seed={303} />
        ) : null}
      </div>
    </div>
  );
}

function GifCapture(props: { f: number }) {
  const { f } = props;
  const env = typedSlice(DEMO_DATA.capture.envCmd, f, 8, 22);
  const ls = typedSlice(DEMO_DATA.capture.lsCmd, f, 28, 46);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={false}>
      <div style={{ padding: "70px 88px", display: "flex", flexDirection: "column", gap: 40, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader eyebrow="KAGE · CAPTURE" headline="Route a shell. List the traffic." rightNote="kage env + kage ls" progress={1} />
        <TerminalFrame title="kage · zsh" badge="PROXY :8080" height={680} fontSize={30} seed={21} padding="44px 48px">
          <div style={{ marginBottom: 20 }}>
            <ShellTokens text={env.shown} />
            <Cursor frame={f} visible={env.active} />
          </div>
          {f >= 28 ? (
            <div style={{ marginBottom: 20 }}>
              <ShellTokens text={ls.shown} />
              <Cursor frame={f} visible={ls.active} />
            </div>
          ) : null}
          <div style={{ display: "flex", flexDirection: "column", gap: 18, fontSize: 23 }}>
            {DEMO_ROWS.map((row, idx) => {
              const start = 48 + idx * 7;
              if (f < start) return null;
              return (
                <div key={row[0]} style={{ opacity: tween(f, start, 6) }}>
                  <JsonRowLine id={row[0]} method={row[1]} status={row[2]} url={row[3]} len={[412, 128, 94, 267][idx]} highlight={idx === 3} />
                </div>
              );
            })}
            {f >= 78 ? <div style={{ color: PALETTE.muted, marginTop: 6 }}>{DEMO_DATA.capture.meta}</div> : null}
          </div>
        </TerminalFrame>
      </div>
    </PaperBackdrop>
  );
}

function GifSync(props: { f: number }) {
  const { f } = props;
  const activeIdx = Math.min(DEMO_ROWS.length - 1, Math.max(0, Math.floor((f - 6) / 14)));
  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={false}>
      <div style={{ padding: "70px 88px", display: "flex", flexDirection: "column", gap: 38, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader eyebrow="KAGE · @GUI" headline={DEMO_DATA.syncHeadline} rightNote="one kaged daemon" progress={1} />
        <div style={{ display: "flex", gap: 40, alignItems: "flex-start" }}>
          <TerminalFrame title="kage ls" badge="SYNC" width={740} height={600} fontSize={22} seed={31} padding="28px 30px">
            <div style={{ marginBottom: 18, fontSize: 21 }}>
              <ShellTokens text={DEMO_DATA.capture.lsCmd} />
            </div>
            {DEMO_ROWS.map((row, idx) => {
              const arrive = 6 + idx * 14;
              if (f < arrive) return null;
              const isActive = idx === activeIdx;
              const isErr = Number(row[2]) >= 400;
              return (
                <div
                  key={row[0]}
                  style={{
                    display: "flex",
                    gap: 18,
                    padding: "16px 14px",
                    marginLeft: -14,
                    marginRight: -14,
                    background: isActive ? "#441a15" : "transparent",
                    borderLeft: isActive ? `5px solid ${PALETTE.blood}` : "5px solid transparent",
                    fontSize: 22,
                  }}
                >
                  <span style={{ color: PALETTE.chalk, fontWeight: 700, minWidth: 68 }}>{row[1]}</span>
                  <span style={{ color: isErr ? PALETTE.blood : "#d8d0c4", fontWeight: 700, minWidth: 50 }}>{row[2]}</span>
                  <span style={{ color: "#cfc6bf", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {row[3].replace("api.shop.example", "").replace("auth.shop.example", "")}
                  </span>
                </div>
              );
            })}
          </TerminalFrame>
          <DesktopShot name="history.png" width={960} seed={53} statusTag="SYNCED" />
        </div>
      </div>
    </PaperBackdrop>
  );
}

function GifDiff(props: { f: number }) {
  const { f } = props;
  const cmd = typedSlice(DEMO_DATA.diff.cmd, f, 4, 24);
  const sweep = tween(f, 36, 12);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={false}>
      <div style={{ padding: "70px 88px", display: "flex", flexDirection: "column", gap: 38, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader eyebrow="KAGE · DIFF" headline="Your agent replays, and reads the diff." progress={1} />
        <TerminalFrame title="kage send · --diff" badge="SIM 0.75" height={590} fontSize={28} seed={41} padding="40px 44px">
          <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", marginBottom: 24 }}>
            <ShellTokens text={cmd.shown} />
            <Cursor frame={f} visible={cmd.active} />
          </div>
          {f >= 28 ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 14, fontSize: 27, opacity: tween(f, 28, 8) }}>
              <div>
                <span style={{ color: "#9a8f8a" }}>"id": </span>
                <span style={{ color: PALETTE.chalk }}>"{DEMO_DATA.diff.replayId}"</span>
                <span style={{ color: "#9a8f8a" }}>  "s": </span>
                <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>200</span>
                <span style={{ color: "#9a8f8a" }}>  "sim": </span>
                <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>0.75</span>
              </div>
              <div
                style={{
                  position: "relative",
                  padding: "16px 22px",
                  borderLeft: `7px solid ${PALETTE.blood}`,
                  background: "#4d1914",
                  opacity: sweep > 0 ? 1 : 0.25,
                }}
              >
                <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>"changed": [</span>
                <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{'"$.x_test=\\"1\\""'}</span>
                <span style={{ color: "#e5dcd5" }}>, </span>
                <span style={{ color: PALETTE.blood, fontWeight: 700 }}>{'"$.x_test=null"'}</span>
                <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>]</span>
              </div>
            </div>
          ) : null}
          <div
            style={{
              marginTop: "auto",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              paddingTop: 22,
              paddingRight: 16,
              borderTop: "2px solid #2e2523",
            }}
          >
            <span style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 26, color: PALETTE.chalk }}>
              {DEMO_DATA.repoUrl}
            </span>
            <span style={{ display: "flex", alignItems: "center", gap: 14, fontFamily: monoFont, fontWeight: 700, fontSize: 22, color: PALETTE.paper }}>
              <span style={{ fontFamily: cjkFont, fontSize: 30, color: PALETTE.chalk }}>影</span>
              KAGE · APACHE-2.0
            </span>
          </div>
        </TerminalFrame>
      </div>
    </PaperBackdrop>
  );
}
