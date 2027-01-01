/** Expected 16:10 dark-theme desktop screenshots under `docs/images/`. */
export const SCREENSHOT_FILES = ["history.png", "browser.png", "projects.png", "intruder.png"] as const;

export type ScreenshotName = (typeof SCREENSHOT_FILES)[number];

export const SCREENSHOT_META: Record<ScreenshotName, { label: string; caption: string }> = {
  "history.png": {
    label: "HTTP History",
    caption: "Captured requests, response panes, and session filtering",
  },
  "projects.png": {
    label: "Projects",
    caption: "Project switcher sharing the same kaged daemon with the CLI",
  },
  "intruder.png": {
    label: "Intruder",
    caption: "Single-packet race attack rows ranked by anomaly score",
  },
  "browser.png": {
    label: "Browser Profiles",
    caption: "Anti-detect Chrome routed through the proxy with passkey sync",
  },
};
