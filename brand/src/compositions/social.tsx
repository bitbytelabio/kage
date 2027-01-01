import { Defs, Grain } from "../art/defs";
import { inkGround, splatter } from "../art/geometry";
import { ART_FINAL, MascotArt } from "../art/mascot";
import { Wordmark } from "../art/wordmark";
import { cjkFont, tagFont } from "../fonts";
import { PALETTE } from "../palette";
import { TrafficRows } from "../scene";
import { DEMO_DATA, ROWS } from "../traffic";

const SOCIAL_W = 1280;
const SOCIAL_H = 640;

const SOCIAL_GROUND = inkGround(-10, SOCIAL_W + 10, SOCIAL_H + 10, (x) => 560 - 155 * (x / SOCIAL_W), 23);
const SOCIAL_SPLATS = [
  ...splatter(61, 5, { x: 24, y: 120, w: 120, h: 240 }),
  ...splatter(62, 4, { x: 420, y: 110, w: 120, h: 220 }),
  ...splatter(63, 3, { x: 1120, y: 40, w: 130, h: 90 }),
];
const SOCIAL_DROPS = splatter(64, 5, { x: 90, y: 550, w: 390, h: 65 });
/** Pick rows with high-contrast statuses so the traffic strip reads immediately at 400 px wide. */
const SOCIAL_ROWS = [ROWS[0], ROWS[3], ROWS[9], ROWS[5]] as const;

/** 1280×640 OpenGraph / link-preview card engineered to stay legible down to 400 px wide. */
export function Social() {
  const [line1, line2] = DEMO_DATA.socialTag.split("\n");
  return (
    <svg viewBox={`0 0 ${SOCIAL_W} ${SOCIAL_H}`} width="100%" height="100%" style={{ position: "absolute", inset: 0 }}>
      <Defs />
      <clipPath id="kage-social-rows-clip">
        <rect x={560} y={440} width={700} height={190} />
      </clipPath>

      <rect width={SOCIAL_W} height={SOCIAL_H} fill="url(#kage-paper)" />

      <g filter="url(#kage-rough)">
        {SOCIAL_SPLATS.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={p.r} fill={PALETTE.ink} />
        ))}
      </g>

      <g transform="translate(36 52) scale(1.16)">
        <MascotArt s={ART_FINAL} />
      </g>

      <g filter="url(#kage-rough)">
        <path d={SOCIAL_GROUND} fill={PALETTE.ink} />
        {SOCIAL_DROPS.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={p.r} fill={PALETTE.paper} />
        ))}
      </g>

      <text x={596} y={178} fill={PALETTE.ink} fontFamily={cjkFont} fontSize={88}>
        影
      </text>
      <Wordmark cx={940} baseline={266} size={236} width={500} rotate={-3} />

      {/* Large high-contrast tagline sized so 1280→400 px remains sharp (~15 px effective cap height). */}
      <text x={614} y={338} fill={PALETTE.chalk} fontFamily={tagFont} fontSize={48} letterSpacing="0.02em">
        <tspan x={614} dy={0} fill={PALETTE.ink}>
          {line1}
        </tspan>
        <tspan x={614} dy={50} fill={PALETTE.ink}>
          {line2}
        </tspan>
      </text>

      <TrafficRows
        x={566}
        y={508}
        lead={32}
        count={4}
        fontSize={17}
        colOffsets={[214, 274, 320]}
        rows={SOCIAL_ROWS}
        opacity={0.95}
        clipPath="url(#kage-social-rows-clip)"
      />

      <Grain width={SOCIAL_W} height={SOCIAL_H} />
    </svg>
  );
}
