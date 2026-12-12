import { Defs } from "../art/defs";
import { FIERCE_EYES, COLLAR, HEAD, ICON, TORSO } from "../art/geometry";
import { PALETTE } from "../palette";

/** 1024×1024 web/desktop app icon: the ink ninja's head and shoulders with white eyes, on red paper. */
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
        </g>
        <g transform={ICON.bust}>
          <g filter="url(#kage-rough)">
            <path d={TORSO} fill={PALETTE.ink} />
            <path d={HEAD} fill={PALETTE.ink} />
            {COLLAR.map((d) => (
              <path key={d} d={d} fill={PALETTE.chalk} />
            ))}
          </g>
          {FIERCE_EYES.map((d) => (
            <path key={d} d={d} fill={PALETTE.chalk} />
          ))}
        </g>
      </g>
    </svg>
  );
}
