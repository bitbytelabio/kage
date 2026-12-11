import { Defs } from "../art/defs";
import { ICON } from "../art/geometry";
import { PALETTE } from "../palette";

/** 1024×1024 web/desktop app icon: a black ink kasa hat over a shadowed face with white eyes, on red paper. */
export function Icon() {
  return (
    <svg viewBox="0 0 512 512" width="100%" height="100%">
      <Defs />
      <clipPath id="kage-tile">
        <rect width={512} height={512} rx={ICON.rx} />
      </clipPath>
      <g clipPath="url(#kage-tile)">
        <rect width={512} height={512} fill="url(#kage-paper)" />
        <g filter="url(#kage-rough)" fill={PALETTE.ink}>
          {ICON.splats.map((p, i) => (
            <circle key={i} cx={p.x} cy={p.y} r={p.r} />
          ))}
          <path d={ICON.face} />
          <path d={ICON.cone} />
          <path d={ICON.brim} />
        </g>
        {ICON.eyes.map((d) => (
          <path key={d} d={d} fill={PALETTE.chalk} />
        ))}
      </g>
    </svg>
  );
}
