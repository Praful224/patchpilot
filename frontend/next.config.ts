import type { NextConfig } from "next";
import { PHASE_DEVELOPMENT_SERVER } from "next/constants";

export default function nextConfig(phase: string): NextConfig {
  const isGhPages = process.env.GITHUB_PAGES === "true";
  const basePath = process.env.NEXT_PUBLIC_BASE_PATH || (isGhPages ? "/patchpilot" : "");

  return {
    reactStrictMode: true,
    distDir: phase === PHASE_DEVELOPMENT_SERVER ? ".next-dev" : ".next",
    ...(isGhPages
      ? {
          output: "export",
          basePath: basePath || undefined,
          assetPrefix: basePath ? `${basePath}/` : undefined,
          trailingSlash: true,
        }
      : {}),
    images: {
      unoptimized: true,
    },
  };
}
