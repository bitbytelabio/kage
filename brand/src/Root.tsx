import { Composition, Still } from "remotion";
import { Banner } from "./compositions/banner";
import { BannerLoop } from "./compositions/banner-loop";
import { Intro } from "./compositions/intro";
import { Icon } from "./compositions/icon";
import { Logo } from "./compositions/logo";
import { HEIGHT, WIDTH } from "./scene";

export function RemotionRoot() {
  return (
    <>
      <Still id="Logo" component={Logo} width={1024} height={1024} />
      <Still id="Icon" component={Icon} width={1024} height={1024} />
      <Still id="Banner" component={Banner} width={WIDTH} height={HEIGHT} />
      <Composition id="BannerGif" component={BannerLoop} durationInFrames={120} fps={30} width={960} height={536} />
      <Composition id="Intro" component={Intro} durationInFrames={150} fps={30} width={1920} height={1080} />
      <Composition id="IntroGif" component={Intro} defaultProps={{ grain: false }} durationInFrames={150} fps={30} width={800} height={450} />
    </>
  );
}
