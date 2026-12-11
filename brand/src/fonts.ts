import { loadFont as loadArchivoNarrow } from "@remotion/google-fonts/ArchivoNarrow";
import { loadFont as loadJetBrainsMono } from "@remotion/google-fonts/JetBrainsMono";
import { loadFont as loadZenAntique } from "@remotion/google-fonts/ZenAntique";

/** Wordmark and tagline (shared with the Fūjin lockup). */
const archivo = loadArchivoNarrow("normal", { weights: ["700"], subsets: ["latin"] });
/** CJK name 影. */
const zen = loadZenAntique("normal", { weights: ["400"], ignoreTooManyRequestsWarning: true });
/** Captured traffic rows inside the cast shadow. */
const mono = loadJetBrainsMono("normal", { weights: ["400"], subsets: ["latin"] });

export const wordFont = archivo.fontFamily;
export const cjkFont = zen.fontFamily;
export const monoFont = mono.fontFamily;

/** Resolves once every family is loaded (for text measurement). */
export const fontsReady = (): Promise<unknown> =>
  Promise.all([archivo.waitUntilDone(), zen.waitUntilDone(), mono.waitUntilDone()]);
