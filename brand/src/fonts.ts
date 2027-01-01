import { loadFont as loadGochiHand } from "@remotion/google-fonts/GochiHand";
import { loadFont as loadJetBrainsMono } from "@remotion/google-fonts/JetBrainsMono";
import { loadFont as loadPermanentMarker } from "@remotion/google-fonts/PermanentMarker";
import { loadFont as loadYujiBoku } from "@remotion/google-fonts/YujiBoku";

/** Brush-marker KAGE wordmark. */
const marker = loadPermanentMarker("normal", { weights: ["400"], subsets: ["latin"] });
/** Handwritten tagline. */
const gochi = loadGochiHand("normal", { weights: ["400"], subsets: ["latin"] });
/** Brush CJK name 影. */
const yuji = loadYujiBoku("normal", { weights: ["400"], ignoreTooManyRequestsWarning: true });
/** Captured traffic rows. */
const mono = loadJetBrainsMono("normal", { weights: ["400", "600", "700"], subsets: ["latin"] });

export const wordFont = marker.fontFamily;
export const tagFont = gochi.fontFamily;
export const cjkFont = yuji.fontFamily;
export const monoFont = mono.fontFamily;
