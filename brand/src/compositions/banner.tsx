import { AbsoluteFill } from "remotion";
import { Backdrop } from "../backdrop";
import { FINAL, Lockup } from "../lockup";

/** 1376×768 README banner: the finished lockup, lamp on the right. */
export function Banner() {
  return (
    <AbsoluteFill>
      <Backdrop />
      <Lockup state={FINAL} />
    </AbsoluteFill>
  );
}
