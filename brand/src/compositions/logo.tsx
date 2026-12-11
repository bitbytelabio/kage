import { AbsoluteFill } from "remotion";
import { Backdrop } from "../backdrop";
import { Mark } from "../mark/mark";

/** 1024×1024 app/social logo: the monochrome K-Shadow monogram centred on cold obsidian ground. */
export function Logo() {
  return (
    <AbsoluteFill>
      <Backdrop lampX={50} />
      <AbsoluteFill style={{ alignItems: "center", justifyContent: "center" }}>
        <Mark size={680} />
      </AbsoluteFill>
    </AbsoluteFill>
  );
}
