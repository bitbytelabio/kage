import { Defs, Grain } from "../art/defs";
import { LOGO_DROPS, LOGO_GROUND, LOGO_SPLATS } from "../art/geometry";
import { ART_FINAL, MascotArt } from "../art/mascot";
import { Wordmark } from "../art/wordmark";
import { PALETTE } from "../palette";

/** 1024×1024 logo: brush "Kage" over the ink ninja on red paper, rising from a rough ink ground under splatter. */
export function Logo() {
  return (
    <svg viewBox="0 0 512 512" width="100%" height="100%">
      <Defs />
      <rect width={512} height={512} fill="url(#kage-paper)" />
      <Wordmark cx={256} baseline={92} size={92} width={260} rotate={-3} />
      <g transform="translate(15 70) scale(0.94)">
        <MascotArt s={ART_FINAL} />
      </g>
      <g filter="url(#kage-rough)">
        <path d={LOGO_GROUND} fill={PALETTE.ink} />
        {LOGO_SPLATS.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={p.r} fill={PALETTE.ink} />
        ))}
        {LOGO_DROPS.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={p.r} fill={PALETTE.paper} />
        ))}
      </g>
      <Grain width={512} height={512} />
    </svg>
  );
}
