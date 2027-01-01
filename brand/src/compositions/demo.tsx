import { Easing, interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { MascotArt } from "../art/mascot";
import { Wordmark } from "../art/wordmark";
import { DesktopShot } from "../components/screenshot";
import { BoundaryWipe, PaperBackdrop, SceneHeader, TAU, tornRectClip, tween } from "../components/stage";
import { Cursor, JsonRowLine, ShellTokens, TerminalFrame, typedSlice } from "../components/terminal";
import { cjkFont, monoFont, tagFont } from "../fonts";
import { PALETTE } from "../palette";
import { TrafficRows } from "../scene";
import { DEMO_DATA, DEMO_ROWS, ROWS } from "../traffic";

export const DEMO_FPS = 30;
export const DEMO_DURATION = 1200; // 40.0 s

/** Frame intervals for every scene; reused by render checks so every beat is visually verified. */
export const DEMO_SCENES = [
  { id: "01-hook", start: 0, end: 120 },
  { id: "02-capture", start: 120, end: 285 },
  { id: "03a-sync-history", start: 285, end: 390 },
  { id: "03b-sync-projects", start: 390, end: 480 },
  { id: "04-diff", start: 480, end: 600 },
  { id: "05-intruder", start: 600, end: 720 },
  { id: "06-browser", start: 720, end: 885 },
  { id: "07-pillars", start: 885, end: 1050 },
  { id: "08-outro", start: 1050, end: 1200 },
] as const;

export const DEMO_POSTER_FRAME = 78;

const WIPE_FRAMES = [
  { at: 120, seed: 101 },
  { at: 285, seed: 102 },
  { at: 480, seed: 103 },
  { at: 600, seed: 104 },
  { at: 720, seed: 105 },
  { at: 885, seed: 106 },
  { at: 1050, seed: 107 },
] as const;

/**
 * 40 s product demo (1920×1080, 30 fps): brand hook, shell capture, shared desktop sync,
 * agent diff, Intruder single-packet race, anti-detect browser + passkey event, three proof points,
 * and install CTA held for ~3.8 s.
 */
export function Demo(props: { grain?: boolean }) {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  const grain = props.grain ?? true;

  let body;
  if (f < 120) body = <HookScene f={f} fps={fps} grain={grain} />;
  else if (f < 285) body = <CaptureScene f={f - 120} grain={grain} />;
  else if (f < 480) body = <SyncScene f={f - 285} grain={grain} />;
  else if (f < 600) body = <DiffScene f={f - 480} grain={grain} />;
  else if (f < 720) body = <IntruderScene f={f - 600} grain={grain} />;
  else if (f < 885) body = <BrowserScene f={f - 720} grain={grain} />;
  else if (f < 1050) body = <PillarsScene f={f - 885} grain={grain} />;
  else body = <OutroScene f={f - 1050} grain={grain} />;

  return (
    <div style={{ position: "relative", width: 1920, height: 1080, overflow: "hidden", background: PALETTE.ink }}>
      {body}
      {WIPE_FRAMES.map((w) => (
        <BoundaryWipe key={w.at} frame={f} at={w.at} seed={w.seed} halfWidth={8} />
      ))}
    </div>
  );
}

/** Scene 1 (0.0–4.0 s): the ninja mark tears in over red paper with the hook line. */
function HookScene(props: { f: number; fps: number; grain: boolean }) {
  const { f, fps } = props;
  const pop = (start: number) => (f < start ? 0 : spring({ frame: f - start, fps, config: { damping: 18, stiffness: 160 } }));
  const textSettle = tween(f, 28, 16);

  const [hookLine1, hookLine2] = DEMO_DATA.socialTag.split("\n");
  return (
    <PaperBackdrop
      width={1920}
      height={1080}
      mode="paper"
      grain={props.grain}
      splat={pop(4)}
      groundShift={-118 + (1 - tween(f, 0, 18)) * 260}
    >
      <svg viewBox="0 0 1920 1080" width="100%" height="100%" style={{ position: "absolute", inset: 0 }}>
        <g transform="translate(150 96) scale(1.88)">
          <MascotArt
            s={{
              body: tween(f, 4, 22),
              eyes: tween(f, 20, 6),
              blink: 0,
              scarf: pop(18),
              wind: (TAU * f) / 52,
            }}
          />
        </g>

        <g opacity={textSettle}>
          <text x={1054} y={248} fill={PALETTE.ink} fontFamily={cjkFont} fontSize={122}>
            影
          </text>
          <rect x={1198} y={178} width={520} height={58} fill={PALETTE.ink} />
          <text x={1222} y={218} fill={PALETTE.chalk} fontFamily={monoFont} fontWeight={700} fontSize={26} letterSpacing="0.08em">
            OPEN-SOURCE PROXY · RUST
          </text>
        </g>

        <Wordmark cx={1395} baseline={520} size={310} width={710} rotate={-3.5} slam={tween(f, 16, 18, 0, 1, Easing.out(Easing.cubic))} />

        <g opacity={textSettle} transform={`translate(0 ${(1 - textSettle) * 18})`}>
          <text x={1056} y={626} fill={PALETTE.ink} fontFamily={tagFont} fontSize={58} letterSpacing="0.015em">
            <tspan x={1056} dy={0}>
              {hookLine1}
            </tspan>
            <tspan x={1056} dy={62}>
              {hookLine2}
            </tspan>
          </text>
        </g>

        <TrafficRows
          x={1056}
          y={862}
          lead={34}
          count={6}
          scroll={f * 1.1}
          fontSize={19}
          colOffsets={[252, 326, 384]}
          rows={ROWS}
          opacity={0.95 * tween(f, 30, 16)}
        />
      </svg>
    </PaperBackdrop>
  );
}

/** Scene 2 (4.0–9.5 s, 165 f): shell routes through Kage and `kage ls` streams NDJSON rows. */
function CaptureScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const header = tween(f, 0, 14);
  const envLine = typedSlice(DEMO_DATA.capture.envCmd, f, 8, 28);
  const curlLine = typedSlice(DEMO_DATA.capture.curlCmd, f, 36, 62);
  const lsLine = typedSlice(DEMO_DATA.capture.lsCmd, f, 70, 92);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={props.grain}>
      <div style={{ padding: "58px 80px 64px", display: "flex", flexDirection: "column", gap: 38, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader
          eyebrow="01 / CAPTURE"
          headline="Route a shell through Kage."
          rightNote="starts kaged + CA trust automatically"
          progress={header}
        />

        <TerminalFrame title="kage · zsh" badge="PROXY :8080" height={740} fontSize={23} seed={21} padding="34px 40px">
          <div style={{ minHeight: 38 }}>
            <ShellTokens text={envLine.shown} />
            <Cursor frame={f} visible={envLine.active || (!curlLine.active && !envLine.done && f >= 6)} />
          </div>
          {f >= 30 ? (
            <div style={{ color: "#9e938d", fontSize: 19, marginBottom: 14, opacity: tween(f, 30, 8) }}>
              # exports KAGE_DATA, KAGE_SESSION, HTTP_PROXY, HTTPS_PROXY, SSL_CERT_FILE
            </div>
          ) : (
            <div style={{ height: 30, marginBottom: 14 }} />
          )}

          {f >= 36 ? (
            <div style={{ minHeight: 38, marginBottom: 18 }}>
              <ShellTokens text={curlLine.shown} />
              <Cursor frame={f} visible={curlLine.active} />
            </div>
          ) : null}

          {f >= 70 ? (
            <div style={{ minHeight: 38, marginBottom: 10 }}>
              <ShellTokens text={lsLine.shown} />
              <Cursor frame={f} visible={lsLine.active} />
            </div>
          ) : null}

          <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 4, fontSize: 22 }}>
            {DEMO_ROWS.map((row, idx) => {
              const start = 96 + idx * 8;
              if (f < start) return null;
              const p = tween(f, start, 8);
              return (
                <div key={row[0]} style={{ opacity: p, transform: `translateY(${(1 - p) * 10}px)` }}>
                  <JsonRowLine id={row[0]} method={row[1]} status={row[2]} url={row[3]} len={[412, 128, 94, 267][idx]} highlight={idx === 3} />
                </div>
              );
            })}
            {f >= 130 ? (
              <div style={{ color: PALETTE.muted, marginTop: 4, opacity: tween(f, 130, 8) }}>
                {DEMO_DATA.capture.meta}
              </div>
            ) : null}
          </div>
        </TerminalFrame>
      </div>
    </PaperBackdrop>
  );
}

/** Scene 3 (9.5–16.0 s, 195 f): same traffic arrives in CLI and desktop app (`history.png` → `projects.png`). */
function SyncScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const header = tween(f, 0, 14);
  const showProjects = f >= 105;
  const swap = tween(f, 105, 14);

  // Highlight rows as they appear in lockstep between the CLI rail and desktop sync bar.
  const activeIdx = Math.min(DEMO_ROWS.length - 1, Math.max(0, Math.floor((f - 12) / 18)));
  const activeRow = DEMO_ROWS[activeIdx];
  const guiCmd = typedSlice(DEMO_DATA.guiLs.cmd, f, 110, 136);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={props.grain}>
      <div style={{ padding: "54px 80px 56px", display: "flex", flexDirection: "column", gap: 34, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader
          eyebrow="02 / SYNC"
          headline={DEMO_DATA.syncHeadline}
          rightNote="same kaged daemon · --data @gui"
          progress={header}
        />

        <div style={{ display: "flex", alignItems: "flex-start", gap: 40, flex: 1 }}>
          <div style={{ width: 760, display: "flex", flexDirection: "column", gap: 22 }}>
            {!showProjects ? (
              <TerminalFrame title="kage ls · live" badge="LIVE SYNC" height={600} fontSize={18} seed={31} padding="24px 26px">
                <div style={{ marginBottom: 14 }}>
                  <ShellTokens text={DEMO_DATA.capture.lsCmd} />
                </div>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "226px 78px 58px 1fr",
                    fontSize: 14,
                    color: PALETTE.dim,
                    letterSpacing: "0.08em",
                    borderBottom: "1px solid #2e2523",
                    paddingBottom: 8,
                    marginBottom: 8,
                  }}
                >
                  <span>ID</span>
                  <span>METHOD</span>
                  <span>CODE</span>
                  <span>TARGET</span>
                </div>
                {DEMO_ROWS.map((row, idx) => {
                  const arrive = 12 + idx * 18;
                  if (f < arrive) return null;
                  const p = tween(f, arrive, 8);
                  const isActive = idx === activeIdx;
                  const isErr = Number(row[2]) >= 400;
                  return (
                    <div
                      key={row[0]}
                      style={{
                        display: "grid",
                        gridTemplateColumns: "226px 78px 58px 1fr",
                        alignItems: "center",
                        padding: "12px 10px",
                        marginLeft: -10,
                        marginRight: -10,
                        background: isActive ? "#441a15" : "transparent",
                        borderLeft: isActive ? `4px solid ${PALETTE.blood}` : "4px solid transparent",
                        opacity: p,
                        transform: `translateX(${(1 - p) * -12}px)`,
                        fontSize: 17,
                      }}
                    >
                      <span style={{ color: isActive ? PALETTE.chalk : "#9a8f8a" }}>{row[0]}</span>
                      <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{row[1]}</span>
                      <span style={{ color: isErr ? PALETTE.blood : "#d8d0c4", fontWeight: 700 }}>{row[2]}</span>
                      <span style={{ color: "#bfb5ae", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {row[3].replace("api.shop.example", "").replace("auth.shop.example", "")}
                      </span>
                    </div>
                  );
                })}
                <div style={{ marginTop: "auto", paddingTop: 14, borderTop: "1px solid #2e2523", color: PALETTE.muted, fontSize: 16 }}>
                  {DEMO_DATA.capture.meta}
                </div>
              </TerminalFrame>
            ) : (
              <TerminalFrame title="kage --data @gui" badge="SHARED PROJECT" height={600} fontSize={20} seed={35} padding="28px 30px">
                <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", marginBottom: 18 }}>
                  <ShellTokens text={guiCmd.shown} />
                  <Cursor frame={f} visible={guiCmd.active} />
                </div>
                {f >= 138 ? (
                  <div
                    style={{
                      padding: "18px 20px",
                      background: "#441a15",
                      borderLeft: `5px solid ${PALETTE.blood}`,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-word",
                      fontSize: 19,
                      lineHeight: 1.55,
                      opacity: tween(f, 138, 8),
                    }}
                  >
                    <span style={{ color: "#c8bdb6" }}>{"{\n"}</span>
                    <span style={{ color: "#9a8f8a" }}>{'  "id": '}</span>
                    <span style={{ color: PALETTE.chalk }}>{'"1796880000-00000033",\n'}</span>
                    <span style={{ color: "#9a8f8a" }}>{'  "m": '}</span>
                    <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{'"POST",\n'}</span>
                    <span style={{ color: "#9a8f8a" }}>{'  "url": '}</span>
                    <span style={{ color: "#e5dcd5" }}>{'"https://api.shop.example/v1/checkout",\n'}</span>
                    <span style={{ color: "#9a8f8a" }}>{'  "s": '}</span>
                    <span style={{ color: PALETTE.blood, fontWeight: 700 }}>{'500,\n'}</span>
                    <span style={{ color: "#9a8f8a" }}>{'  "len": '}</span>
                    <span style={{ color: PALETTE.chalk }}>{"267\n"}</span>
                    <span style={{ color: "#c8bdb6" }}>{"}"}</span>
                  </div>
                ) : null}
                {f >= 146 ? (
                  <div style={{ marginTop: 14, color: PALETTE.muted, fontSize: 17, opacity: tween(f, 146, 8) }}>{DEMO_DATA.guiLs.meta}</div>
                ) : null}
              </TerminalFrame>
            )}
          </div>

          <div style={{ width: 960, display: "flex", flexDirection: "column", gap: 14 }}>
            {!showProjects ? (
              <>
                <DesktopShot name="history.png" width={960} seed={53} statusTag="SYNCED" />
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "10px 18px",
                    background: "#201b1a",
                    borderLeft: `5px solid ${PALETTE.paper}`,
                    fontFamily: monoFont,
                    fontSize: 17,
                    color: PALETTE.chalk,
                  }}
                >
                  <span>
                    <strong style={{ color: PALETTE.blood }}>+ ROW</strong>{" "}
                    {activeRow[0]} · {activeRow[1]} {activeRow[2]} · {activeRow[3]}
                  </span>
                  <span style={{ color: PALETTE.muted }}>{activeIdx + 1} / {DEMO_ROWS.length}</span>
                </div>
              </>
            ) : (
              <div style={{ opacity: swap, transform: `translateY(${(1 - swap) * 16}px)` }}>
                <DesktopShot name="projects.png" width={960} seed={57} statusTag="@GUI" />
                <div
                  style={{
                    marginTop: 14,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "10px 18px",
                    background: "#201b1a",
                    borderLeft: `5px solid ${PALETTE.paper}`,
                    fontFamily: monoFont,
                    fontSize: 17,
                    color: PALETTE.chalk,
                  }}
                >
                  <span>Shared project directory · desktop &amp; CLI attach to one kaged</span>
                  <span style={{ color: PALETTE.muted }}>kage project ls</span>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </PaperBackdrop>
  );
}

/** Scene 4 (16.0–20.0 s, 120 f): `kage send --diff` with changed fields highlighted clearly. */
function DiffScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const header = tween(f, 0, 12);
  const cmd = typedSlice(DEMO_DATA.diff.cmd, f, 4, 28);
  const outIn = tween(f, 32, 10);
  const markSweep = tween(f, 44, 16);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={props.grain}>
      <div style={{ padding: "58px 80px 64px", display: "flex", flexDirection: "column", gap: 38, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader
          eyebrow="03 / REPLAY & DIFF"
          headline="Your agent replays, and reads the diff."
          rightNote="Repeater in one command"
          progress={header}
        />

        <div style={{ display: "flex", gap: 40, flex: 1, alignItems: "stretch" }}>
          <TerminalFrame title="kage send · --diff" badge="JSON DIFF" width={1260} height={680} fontSize={23} seed={41} padding="34px 38px">
            <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", marginBottom: 24 }}>
              <ShellTokens text={cmd.shown} />
              <Cursor frame={f} visible={cmd.active} />
            </div>

            {f >= 32 ? (
              <div style={{ opacity: outIn, display: "flex", flexDirection: "column", gap: 6, fontSize: 22, lineHeight: 1.5 }}>
                <div style={{ color: "#9a8f8a" }}>{"{"}</div>
                <div style={{ paddingLeft: 26 }}>
                  <span style={{ color: "#9a8f8a" }}>"id": </span>
                  <span style={{ color: PALETTE.chalk }}>"{DEMO_DATA.diff.replayId}"</span>
                  <span style={{ color: "#9a8f8a" }}>,  "parent": </span>
                  <span style={{ color: "#d4cbc4" }}>"{DEMO_DATA.diff.baseId}"</span>
                  <span style={{ color: "#9a8f8a" }}>,</span>
                </div>
                <div style={{ paddingLeft: 26 }}>
                  <span style={{ color: "#9a8f8a" }}>"s": </span>
                  <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{DEMO_DATA.diff.status}</span>
                  <span style={{ color: "#9a8f8a" }}>,  "len": </span>
                  <span style={{ color: PALETTE.chalk }}>{DEMO_DATA.diff.len}</span>
                  <span style={{ color: "#9a8f8a" }}>,  "ms": </span>
                  <span style={{ color: PALETTE.chalk }}>{DEMO_DATA.diff.ms}</span>
                  <span style={{ color: "#9a8f8a" }}>,  "mode": </span>
                  <span style={{ color: "#d4cbc4" }}>"proxy"</span>
                  <span style={{ color: "#9a8f8a" }}>,</span>
                </div>
                <div style={{ paddingLeft: 26 }}>
                  <span style={{ color: "#9a8f8a" }}>"sim": </span>
                  <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{DEMO_DATA.diff.sim}</span>
                  <span style={{ color: "#9a8f8a" }}>,  "diff": {"{"}</span>
                </div>
                <div style={{ paddingLeft: 56 }}>
                  <span style={{ color: "#9a8f8a" }}>"similarity": </span>
                  <span style={{ color: PALETTE.chalk }}>{DEMO_DATA.diff.sim}</span>
                  <span style={{ color: "#9a8f8a" }}>,  "kind": </span>
                  <span style={{ color: PALETTE.chalk }}>"json"</span>
                  <span style={{ color: "#9a8f8a" }}>,  "status_equal": </span>
                  <span style={{ color: PALETTE.chalk }}>true</span>
                  <span style={{ color: "#9a8f8a" }}>,</span>
                </div>

                <div
                  style={{
                    position: "relative",
                    marginLeft: 44,
                    marginRight: 16,
                    padding: "10px 14px",
                    marginTop: 6,
                    marginBottom: 6,
                    borderLeft: `6px solid ${PALETTE.blood}`,
                    overflow: "hidden",
                  }}
                >
                  <div
                    style={{
                      position: "absolute",
                      inset: 0,
                      background: "#4d1914",
                      transformOrigin: "left center",
                      transform: `scaleX(${markSweep})`,
                    }}
                  />
                  <div style={{ position: "relative" }}>
                    <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>"changed": [</span>
                    <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>{'"$.x_test=\\"1\\""'}</span>
                    <span style={{ color: "#e5dcd5" }}>, </span>
                    <span style={{ color: PALETTE.blood, fontWeight: 700 }}>{'"$.x_test=null"'}</span>
                    <span style={{ color: PALETTE.chalk, fontWeight: 700 }}>]</span>
                  </div>
                </div>

                <div style={{ paddingLeft: 26, color: "#9a8f8a" }}>{"}"}</div>
                <div style={{ color: "#9a8f8a" }}>{"}"}</div>
              </div>
            ) : null}
          </TerminalFrame>

          <div
            style={{
              width: 460,
              display: "flex",
              flexDirection: "column",
              justifyContent: "center",
              gap: 24,
              opacity: markSweep,
              transform: `translateX(${(1 - markSweep) * 20}px)`,
            }}
          >
            <div style={{ padding: "28px 30px", background: PALETTE.paper, clipPath: tornRectClip(83, 0.8, 12, 8) }}>
              <div style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 16, letterSpacing: "0.14em", color: PALETTE.ink }}>
                SIMILARITY
              </div>
              <div style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 88, lineHeight: 1.0, color: PALETTE.ink, marginTop: 4 }}>
                0.75
              </div>
              <div style={{ fontFamily: monoFont, fontWeight: 600, fontSize: 18, color: PALETTE.tag, marginTop: 10 }}>
                volatile ids masked before diff
              </div>
            </div>

            <div style={{ padding: "24px 28px", background: "#211b1a", borderLeft: `6px solid ${PALETTE.blood}`, fontFamily: monoFont, fontSize: 21, lineHeight: 1.7 }}>
              <div style={{ color: PALETTE.muted, fontSize: 15, letterSpacing: "0.12em", marginBottom: 8 }}>CHANGED</div>
              <div style={{ color: PALETTE.chalk, fontWeight: 700 }}>+ $.x_test = "1"</div>
              <div style={{ color: PALETTE.blood, fontWeight: 700 }}>- $.x_test = null</div>
            </div>
          </div>
        </div>
      </div>
    </PaperBackdrop>
  );
}

/** Scene 5 (20.0–24.0 s, 120 f): Intruder single-packet race attack + `intruder.png`. */
function IntruderScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const header = tween(f, 0, 12);
  const startCmdText = "kage job start intruder --from 1796880000-00000033 \\\n  --example race-single-packet-attack";
  const startCmd = typedSlice(startCmdText, f, 4, 28);
  const rowsCmd = typedSlice(DEMO_DATA.intruder.rowsCmd, f, 36, 52);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={props.grain}>
      <div style={{ padding: "54px 80px 56px", display: "flex", flexDirection: "column", gap: 34, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader
          eyebrow="04 / INTRUDER"
          headline="Single-packet race attacks in one command."
          rightNote="ranked by anomaly score"
          progress={header}
        />

        <div style={{ display: "flex", alignItems: "flex-start", gap: 40, flex: 1 }}>
          <TerminalFrame title="kage job · intruder" badge="RACE" width={760} height={620} fontSize={19} seed={63} padding="26px 28px">
            <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", marginBottom: 8 }}>
              <ShellTokens text={startCmd.shown} />
              <Cursor frame={f} visible={startCmd.active} />
            </div>
            {f >= 30 ? (
              <div style={{ color: PALETTE.muted, fontSize: 17, marginBottom: 20, opacity: tween(f, 30, 6) }}>
                {DEMO_DATA.intruder.startOut}
              </div>
            ) : null}

            {f >= 36 ? (
              <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", marginBottom: 14 }}>
                <ShellTokens text={rowsCmd.shown} />
                <Cursor frame={f} visible={rowsCmd.active} />
              </div>
            ) : null}

            <div style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 4 }}>
              {DEMO_DATA.intruder.rows.map((r, i) => {
                const start = 56 + i * 7;
                if (f < start) return null;
                const p = tween(f, start, 8);
                const hit = r.anomaly >= 1;
                return (
                  <div
                    key={r.n}
                    style={{
                      padding: "12px 14px",
                      background: hit ? "#471a15" : "#1d1817",
                      borderLeft: `5px solid ${hit ? PALETTE.blood : "#473d3a"}`,
                      opacity: p,
                      fontSize: 17,
                      lineHeight: 1.45,
                    }}
                  >
                    <div>
                      <span style={{ color: "#9a8f8a" }}>n={r.n}  status=</span>
                      <span style={{ color: hit ? PALETTE.blood : "#d8d0c4", fontWeight: 700 }}>{r.status}</span>
                      <span style={{ color: "#9a8f8a" }}>  len=</span>
                      <span style={{ color: PALETTE.chalk }}>{r.len}</span>
                      <span style={{ color: "#9a8f8a" }}>  ms=</span>
                      <span style={{ color: PALETTE.chalk }}>{r.ms}</span>
                      <span style={{ color: "#9a8f8a" }}>  anomaly=</span>
                      <span style={{ color: hit ? PALETTE.chalk : "#9a8f8a", fontWeight: hit ? 700 : 400 }}>{r.anomaly}</span>
                    </div>
                    {r.reasons.length > 0 ? (
                      <div style={{ color: "#dfb9a5", fontSize: 15, marginTop: 2 }}>
                        reasons: [{r.reasons.map((x) => `"${x}"`).join(", ")}]
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          </TerminalFrame>

          <div style={{ width: 960, display: "flex", flexDirection: "column", gap: 14 }}>
            <DesktopShot name="intruder.png" width={960} seed={67} statusTag="SINGLE-PACKET" />
            <div
              style={{
                padding: "10px 18px",
                background: "#201b1a",
                borderLeft: `5px solid ${PALETTE.blood}`,
                fontFamily: monoFont,
                fontSize: 17,
                color: PALETTE.chalk,
              }}
            >
              Also built in: 52-check active scanner · crawl · Interactsh OAST · authz matrix
            </div>
          </div>
        </div>
      </div>
    </PaperBackdrop>
  );
}

/** Scene 6 (24.0–29.5 s, 165 f): anti-detect Chrome profile and vault-synced passkey event (`browser.png`). */
function BrowserScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const header = tween(f, 0, 14);
  const openCmd = typedSlice(DEMO_DATA.browser.openCmd, f, 6, 36);
  const watchCmd = typedSlice(DEMO_DATA.browser.watchCmd, f, 48, 64);
  const evIn = tween(f, 68, 12);

  return (
    <PaperBackdrop width={1920} height={1080} mode="ink" grain={props.grain}>
      <div style={{ padding: "54px 80px 56px", display: "flex", flexDirection: "column", gap: 34, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader
          eyebrow="05 / BROWSER & PASSKEYS"
          headline="Anti-detect Chrome. Vault-synced passkeys."
          rightNote="routed through the proxy"
          progress={header}
        />

        <div style={{ display: "flex", alignItems: "flex-start", gap: 40, flex: 1 }}>
          <TerminalFrame title="kage browser · watch" badge="WEBAUTHN" width={760} height={620} fontSize={19} seed={71} padding="26px 28px">
            <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-word", marginBottom: 10 }}>
              <ShellTokens text={openCmd.shown} />
              <Cursor frame={f} visible={openCmd.active} />
            </div>
            {f >= 39 ? (
              <div style={{ color: "#bfb5ae", fontSize: 17, whiteSpace: "pre", marginBottom: 26, opacity: tween(f, 39, 8) }}>
                {'{"url":"https://app.example/login","title":"Sign in",\n "loaded":true,"headless":false}'}
              </div>
            ) : null}

            {f >= 48 ? (
              <div style={{ marginBottom: 16 }}>
                <ShellTokens text={watchCmd.shown} />
                <Cursor frame={f} visible={watchCmd.active} />
              </div>
            ) : null}

            {f >= 68 ? (
              <div
                style={{
                  opacity: evIn,
                  transform: `translateY(${(1 - evIn) * 12}px)`,
                  padding: "18px 20px",
                  background: "#261c1a",
                  borderLeft: `6px solid ${PALETTE.paper}`,
                  display: "flex",
                  flexDirection: "column",
                  gap: 12,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                  <span
                    style={{
                      fontFamily: monoFont,
                      fontWeight: 700,
                      fontSize: 14,
                      letterSpacing: "0.12em",
                      color: PALETTE.ink,
                      background: PALETTE.chalk,
                      padding: "3px 10px",
                    }}
                  >
                    PASSKEY REGISTERED
                  </span>
                  <span style={{ fontSize: 15, color: PALETTE.muted }}>seq=14</span>
                </div>
                <div style={{ fontSize: 18, lineHeight: 1.5, whiteSpace: "pre-wrap", wordBreak: "break-word", color: PALETTE.chalk }}>
                  {DEMO_DATA.browser.event}
                </div>
              </div>
            ) : null}

            {f >= 92 ? (
              <div style={{ marginTop: "auto", paddingTop: 14, borderTop: "1px solid #2e2523", color: PALETTE.muted, fontSize: 16, opacity: tween(f, 92, 10) }}>
                ES256 software authenticator synced with the project vault
              </div>
            ) : null}
          </TerminalFrame>

          <div style={{ width: 960, display: "flex", flexDirection: "column", gap: 14 }}>
            <DesktopShot name="browser.png" width={960} seed={75} statusTag="PROFILE: ALICE" />
            <div
              style={{
                padding: "10px 18px",
                background: "#201b1a",
                borderLeft: `5px solid ${PALETTE.paper}`,
                fontFamily: monoFont,
                fontSize: 17,
                color: PALETTE.chalk,
              }}
            >
              Launch headed for human login; traffic tagged <strong style={{ color: "#dfb9a5" }}>profile-alice</strong>
            </div>
          </div>
        </div>
      </div>
    </PaperBackdrop>
  );
}

/** Scene 7 (29.5–35.0 s, 165 f): three proof points, one line each, held together for >3 s. */
function PillarsScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const header = tween(f, 0, 14);

  return (
    <PaperBackdrop width={1920} height={1080} mode="paper" grain={props.grain}>
      <div style={{ padding: "88px 120px", display: "flex", flexDirection: "column", gap: 44, height: "100%", boxSizing: "border-box" }}>
        <SceneHeader eyebrow="06 / BUILT TO TRUST" headline="What ships in the binary." progress={header} tone="onPaper" />

        <div style={{ display: "flex", flexDirection: "column", gap: 30, marginTop: 10 }}>
          {DEMO_DATA.pillars.map((item, i) => {
            const p = tween(f, 10 + i * 22, 16);
            return (
              <div
                key={item.index}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 38,
                  padding: "36px 46px",
                  background: PALETTE.ink,
                  clipPath: tornRectClip(110 + i * 11, 0.7, 18, 5),
                  opacity: p,
                  transform: `translateX(${(1 - p) * -42}px)`,
                }}
              >
                <div style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 38, color: PALETTE.blood, minWidth: 66 }}>
                  {item.index}
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ fontFamily: tagFont, fontSize: 56, lineHeight: 1.04, color: PALETTE.chalk }}>
                    {item.title}
                  </div>
                  <div style={{ fontFamily: monoFont, fontWeight: 600, fontSize: 22, color: "#c8bdb6" }}>
                    {item.detail}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </PaperBackdrop>
  );
}

/** Scene 8 (35.0–40.0 s, 150 f): install command + repo URL, settled by 36.2 s and held 3.8 s. */
function OutroScene(props: { f: number; grain: boolean }) {
  const { f } = props;
  const enter = tween(f, 0, 22);
  const cta = tween(f, 12, 20);

  return (
    <PaperBackdrop width={1920} height={1080} mode="paper" grain={props.grain}>
      <svg viewBox="0 0 1920 1080" width="100%" height="100%" style={{ position: "absolute", inset: 0 }}>
        <g transform="translate(52 120) scale(1.72)">
          <MascotArt s={{ body: 1, eyes: 1, blink: 0, scarf: 1, wind: (TAU * f) / 60 }} />
        </g>
        <g opacity={enter}>
          <text x={896} y={248} fill={PALETTE.ink} fontFamily={cjkFont} fontSize={106}>
            影
          </text>
          <Wordmark cx={1310} baseline={338} size={276} width={630} rotate={-3} slam={enter} />
        </g>
      </svg>

      <div
        style={{
          position: "absolute",
          left: 820,
          right: 68,
          top: 410,
          display: "flex",
          flexDirection: "column",
          gap: 24,
          opacity: cta,
          transform: `translateY(${(1 - cta) * 18}px)`,
        }}
      >
        <div
          style={{
            padding: "28px 34px",
            background: PALETTE.ink,
            clipPath: tornRectClip(201, 0.7, 18, 6),
            display: "flex",
            flexDirection: "column",
            gap: 14,
          }}
        >
          <div style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 16, letterSpacing: "0.14em", color: PALETTE.blood }}>
            INSTALL CLI · MACOS &amp; LINUX
          </div>
          <div style={{ fontFamily: monoFont, fontWeight: 600, fontSize: 18.5, color: PALETTE.chalk, lineHeight: 1.45, whiteSpace: "nowrap" }}>
            <span style={{ color: PALETTE.blood, marginRight: 10 }}>$</span>
            {DEMO_DATA.installCmd}
          </div>
        </div>

        <div
          style={{
            padding: "16px 26px",
            background: "#261614",
            fontFamily: monoFont,
            fontSize: 20,
            color: "#e6dad2",
            clipPath: tornRectClip(209, 0.6, 16, 4),
          }}
        >
          <span style={{ color: PALETTE.muted, marginRight: 12 }}>macOS desktop:</span>
          {DEMO_DATA.brewCmd}
        </div>

        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginTop: 12 }}>
          <div style={{ fontFamily: monoFont, fontWeight: 700, fontSize: 40, color: PALETTE.ink, letterSpacing: "0.01em" }}>
            {DEMO_DATA.repoUrl}
          </div>
          <div
            style={{
              fontFamily: monoFont,
              fontWeight: 700,
              fontSize: 20,
              color: PALETTE.chalk,
              background: PALETTE.ink,
              padding: "8px 18px",
              letterSpacing: "0.08em",
            }}
          >
            APACHE-2.0
          </div>
        </div>
      </div>
    </PaperBackdrop>
  );
}
