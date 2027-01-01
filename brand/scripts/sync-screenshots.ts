/**
 * Copies any present screenshots from `../docs/images/` into `public/screenshots/` so Remotion
 * picks them up via `getStaticFiles()` and `staticFile()` without copying the whole repo.
 */
import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { SCREENSHOT_FILES } from "../src/screenshots";

export function syncScreenshots(brandDir: string): string[] {
  const srcDir = resolve(brandDir, "../docs/images");
  const dstDir = resolve(brandDir, "public/screenshots");
  const wanted = new Set<string>(SCREENSHOT_FILES);

  mkdirSync(dstDir, { recursive: true });
  for (const existing of readdirSync(dstDir)) {
    const src = resolve(srcDir, existing);
    if (!wanted.has(existing) || !existsSync(src)) {
      rmSync(resolve(dstDir, existing), { force: true });
    }
  }

  const copied: string[] = [];
  for (const name of SCREENSHOT_FILES) {
    const src = resolve(srcDir, name);
    if (existsSync(src)) {
      copyFileSync(src, resolve(dstDir, name));
      copied.push(name);
    }
  }
  return copied;
}

const entry = process.argv[1] ?? "";
if (entry.endsWith("sync-screenshots.ts")) {
  const brandDir = resolve(dirname(entry), "..");
  const copied = syncScreenshots(brandDir);
  console.log(copied.length > 0 ? `synced screenshots: ${copied.join(", ")}` : "no docs/images/*.png found; using placeholders");
}
