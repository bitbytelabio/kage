import { AbsoluteFill } from "remotion";
import { PALETTE } from "./mark/geometry";

/** Brand ground: near-black wall, a warm lamp pool from above (`lampX`, % of the width) and a 22px dot field. */
export function Backdrop(props: { opacity?: number; lampX?: number }) {
  const lampX = props.lampX ?? 88;
  return (
    <AbsoluteFill style={{ backgroundColor: PALETTE.ground }}>
      <AbsoluteFill
        style={{
          opacity: props.opacity ?? 1,
          background: `radial-gradient(58% 62% at ${lampX}% -8%, rgb(${PALETTE.lamp} / 0.13), transparent 72%)`,
        }}
      >
        <AbsoluteFill
          style={{
            backgroundImage: "radial-gradient(circle at 1px 1px, rgb(255 255 255 / 0.04) 1px, transparent 0)",
            backgroundSize: "22px 22px",
            backgroundPosition: "10px 10px",
          }}
        />
      </AbsoluteFill>
    </AbsoluteFill>
  );
}
