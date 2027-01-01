import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { Config } from "@remotion/cli/config";
import { syncScreenshots } from "./scripts/sync-screenshots";

const cwd = process.cwd();
const brandDir = existsSync(resolve(cwd, "remotion.config.ts")) ? cwd : resolve(cwd, "brand");
if (existsSync(resolve(brandDir, "remotion.config.ts"))) {
  syncScreenshots(brandDir);
}

Config.setVideoImageFormat("png");
Config.setOverwriteOutput(true);
