import { AbsoluteFill } from "remotion";
import { Backdrop } from "../backdrop";
import { Mark } from "../mark/mark";

/** 1024×1024 app/social logo: the shadow-clone chevron centred on the brand ground. */
export function Logo() {
  return (
    <AbsoluteFill>
      <Backdrop lampX={50} />
      <AbsoluteFill style={{ alignItems: "center", justifyContent: "center" }}>
        <Mark size={640} />
      </AbsoluteFill>
    </AbsoluteFill>
  );
}
