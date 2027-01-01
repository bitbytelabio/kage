import { Composition, Still } from "remotion";
import { Banner } from "./compositions/banner";
import { BannerLoop } from "./compositions/banner-loop";
import { DEMO_DURATION, DEMO_FPS, Demo } from "./compositions/demo";
import { DEMO_GIF_DURATION, DemoGif } from "./compositions/demo-gif";
import { Intro } from "./compositions/intro";
import { Icon } from "./compositions/icon";
import { Logo } from "./compositions/logo";
import { Social } from "./compositions/social";
import { HEIGHT, WIDTH } from "./scene";

export function RemotionRoot() {
  return (
    <>
      <Still id="Logo" component={Logo} width={1024} height={1024} />
      <Still id="Icon" component={Icon} width={1024} height={1024} />
      <Still id="Banner" component={Banner} width={WIDTH} height={HEIGHT} />
      <Still id="Social" component={Social} width={1280} height={640} />
      <Composition id="BannerGif" component={BannerLoop} durationInFrames={120} fps={30} width={960} height={536} />
      <Composition id="Intro" component={Intro} durationInFrames={150} fps={30} width={1920} height={1080} />
      <Composition id="IntroGif" component={Intro} defaultProps={{ grain: false }} durationInFrames={150} fps={30} width={800} height={450} />
      <Composition id="Demo" component={Demo} durationInFrames={DEMO_DURATION} fps={DEMO_FPS} width={1920} height={1080} />
      <Composition id="DemoGif" component={DemoGif} durationInFrames={DEMO_GIF_DURATION} fps={30} width={960} height={540} />
    </>
  );
}
