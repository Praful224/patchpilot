import type { MetadataRoute } from "next";
import { INITIAL_CVE_BUNDLES } from "@/lib/mock-data";
import { SITE_URL } from "@/lib/site";

export const dynamic = "force-static";

export default function sitemap(): MetadataRoute.Sitemap {
  const now = new Date();
  const staticRoutes: MetadataRoute.Sitemap = [
    {
      url: `${SITE_URL}/`,
      lastModified: now,
      changeFrequency: "hourly",
      priority: 1.0,
    },
    {
      url: `${SITE_URL}/advisories/`,
      lastModified: now,
      changeFrequency: "hourly",
      priority: 0.95,
    },
    {
      url: `${SITE_URL}/review/`,
      lastModified: now,
      changeFrequency: "daily",
      priority: 0.85,
    },
    {
      url: `${SITE_URL}/architecture/`,
      lastModified: now,
      changeFrequency: "weekly",
      priority: 0.7,
    },
    {
      url: `${SITE_URL}/audit/`,
      lastModified: now,
      changeFrequency: "daily",
      priority: 0.7,
    },
  ];

  const cveRoutes: MetadataRoute.Sitemap = INITIAL_CVE_BUNDLES.map((b) => ({
    url: `${SITE_URL}/review/${b.cve.cve_id}/`,
    lastModified: new Date(b.cve.modified_at || b.cve.published_at || now),
    changeFrequency: "daily",
    priority: b.signals.in_cisa_kev ? 0.95 : 0.85,
  }));

  return [...staticRoutes, ...cveRoutes];
}
