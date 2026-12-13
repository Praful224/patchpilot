export const SITE_ORIGIN = (
  process.env.NEXT_PUBLIC_SITE_URL || "https://praful224.github.io"
).replace(/\/$/, "");

export const SITE_BASE_PATH =
  process.env.NEXT_PUBLIC_BASE_PATH ??
  (process.env.GITHUB_PAGES === "true" ? "/patchpilot" : "/patchpilot");

export const SITE_URL = `${SITE_ORIGIN}${SITE_BASE_PATH}`;
