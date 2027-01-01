import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const repoDir = path.resolve(siteDir, "..");
const brandDir = path.join(repoDir, "assets", "brand");
const imagesDir = path.join(repoDir, "docs", "images");
const mediaOut = path.join(siteDir, "public", "media");
const genOut = path.join(siteDir, "src", "generated");

fs.rmSync(mediaOut, { recursive: true, force: true });
fs.mkdirSync(path.join(mediaOut, "images"), { recursive: true });
fs.mkdirSync(path.join(mediaOut, "icons"), { recursive: true });
fs.mkdirSync(genOut, { recursive: true });

function readPngSize(filePath) {
  const buf = fs.readFileSync(filePath);
  if (buf.length < 24 || buf.toString("hex", 0, 8) !== "89504e470d0a1a0a") {
    return null;
  }
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function copyIfExists(src, dest) {
  if (!fs.existsSync(src)) return false;
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
  return true;
}

// Icons and SVG marks.
for (const icon of [
  "favicon.ico",
  "apple-touch-icon.png",
  "kage-icon-32.png",
  "kage-icon-192.png",
  "kage-icon-512.png",
]) {
  copyIfExists(path.join(brandDir, "icons", icon), path.join(mediaOut, "icons", icon));
}
copyIfExists(path.join(brandDir, "kage-head.svg"), path.join(mediaOut, "kage-head.svg"));
copyIfExists(path.join(brandDir, "kage-mark.svg"), path.join(mediaOut, "kage-mark.svg"));

// Hero video: prefer kage-demo.mp4, fall back to kage-intro.mp4 until demo lands.
const hasDemoVideo = copyIfExists(
  path.join(brandDir, "kage-demo.mp4"),
  path.join(mediaOut, "kage-demo.mp4"),
);
const demoVideo = hasDemoVideo
  ? "media/kage-demo.mp4"
  : copyIfExists(path.join(brandDir, "kage-intro.mp4"), path.join(mediaOut, "kage-intro.mp4"))
    ? "media/kage-intro.mp4"
    : null;

// Hero poster: prefer kage-demo-poster.png, fall back to kage-banner.png.
const demoPosterSrc = path.join(brandDir, "kage-demo-poster.png");
const bannerSrc = path.join(brandDir, "kage-banner.png");
const hasDemoPoster = copyIfExists(demoPosterSrc, path.join(mediaOut, "kage-demo-poster.png"));
let demoPoster = null;
let demoPosterSize = { width: 1376, height: 768 };
if (hasDemoPoster) {
  demoPoster = "media/kage-demo-poster.png";
  demoPosterSize = readPngSize(demoPosterSrc) ?? demoPosterSize;
} else if (copyIfExists(bannerSrc, path.join(mediaOut, "kage-banner.png"))) {
  demoPoster = "media/kage-banner.png";
  demoPosterSize = readPngSize(bannerSrc) ?? demoPosterSize;
}

// Social share image: prefer kage-social.png (1280x640), fall back to kage-banner.png.
const socialSrc = path.join(brandDir, "kage-social.png");
const hasSocial = copyIfExists(socialSrc, path.join(mediaOut, "kage-social.png"));
let socialImage = "media/kage-banner.png";
let socialSize = readPngSize(bannerSrc) ?? { width: 1376, height: 768 };
if (hasSocial) {
  socialImage = "media/kage-social.png";
  socialSize = readPngSize(socialSrc) ?? { width: 1280, height: 640 };
}

// Desktop screenshots (16:10 at 2x, dark theme).
const screenshots = {};
for (const name of ["history", "browser", "projects", "intruder"]) {
  const src = path.join(imagesDir, `${name}.png`);
  if (copyIfExists(src, path.join(mediaOut, "images", `${name}.png`))) {
    const size = readPngSize(src) ?? { width: 1600, height: 1000 };
    screenshots[name] = {
      exists: true,
      src: `media/images/${name}.png`,
      repoPath: `docs/images/${name}.png`,
      width: size.width,
      height: size.height,
    };
  } else {
    screenshots[name] = {
      exists: false,
      src: null,
      repoPath: `docs/images/${name}.png`,
      width: 1600,
      height: 1000,
    };
  }
}

// Workspace version from Cargo.toml.
let version = "4.1.3";
const cargoPath = path.join(repoDir, "Cargo.toml");
if (fs.existsSync(cargoPath)) {
  const cargo = fs.readFileSync(cargoPath, "utf8");
  const pkgSection = cargo.match(/\[workspace\.package\]([\s\S]*?)(\n\[|$)/);
  const vm = pkgSection?.[1]?.match(/^\s*version\s*=\s*"([^"]+)"/m);
  if (vm) version = vm[1];
}

const manifest = {
  version,
  demoVideo,
  demoVideoFallback: !hasDemoVideo,
  demoPoster,
  demoPosterFallback: !hasDemoPoster,
  demoPosterWidth: demoPosterSize.width,
  demoPosterHeight: demoPosterSize.height,
  socialImage,
  socialFallback: !hasSocial,
  socialWidth: socialSize.width,
  socialHeight: socialSize.height,
  screenshots,
};

fs.writeFileSync(path.join(genOut, "media.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(
  `sync-assets: version=${version} demo=${demoVideo} (fallback=${!hasDemoVideo}) poster=${demoPoster} (fallback=${!hasDemoPoster}) social=${socialImage} (fallback=${!hasSocial}) screenshots=${Object.values(screenshots).filter((s) => s.exists).length}/4`,
);
