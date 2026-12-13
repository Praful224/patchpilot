import type { Metadata } from "next";
import { ReviewConsole } from "@/components/ReviewConsole";
import { INITIAL_CVE_BUNDLES } from "@/lib/mock-data";
import { SITE_URL } from "@/lib/site";

export function generateStaticParams() {
  return INITIAL_CVE_BUNDLES.map((bundle) => ({
    cveId: bundle.cve.cve_id,
  }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ cveId: string }>;
}): Promise<Metadata> {
  const { cveId } = await params;
  const bundle = INITIAL_CVE_BUNDLES.find(
    (b) => b.cve.cve_id.toUpperCase() === cveId.toUpperCase()
  );

  if (!bundle) {
    return {
      title: `${cveId.toUpperCase()} Fix & Remediation Review`,
      description: `Verify package versions and deterministic remediation scripts for ${cveId.toUpperCase()}.`,
    };
  }

  const ecos = Array.from(
    new Set(bundle.affected_packages.map((p) => p.ecosystem))
  ).slice(0, 4);
  const pkgNames = Array.from(
    new Set(bundle.affected_packages.map((p) => p.package_name))
  ).slice(0, 3);

  const title = `${bundle.cve.cve_id} Fix & Remediation${
    ecos.length > 0 ? ` (${ecos.join(", ")})` : ""
  }`;
  const desc = `${bundle.cve.title} — CVSS ${bundle.cve.cvss_v3_score.toFixed(1)}, EPSS ${(
    bundle.signals.epss_score * 100
  ).toFixed(1)}%${bundle.signals.in_cisa_kev ? ", CISA KEV Active" : ""}. Affected packages: ${
    pkgNames.join(", ") || "See advisory"
  }.`.slice(0, 160);

  return {
    title,
    description: desc,
    alternates: {
      canonical: `${SITE_URL}/review/${bundle.cve.cve_id}/`,
    },
    openGraph: {
      type: "article",
      url: `${SITE_URL}/review/${bundle.cve.cve_id}/`,
      title: `${title} | PatchPilot.`,
      description: desc,
      publishedTime: bundle.cve.published_at,
      modifiedTime: bundle.cve.modified_at,
    },
  };
}

export default async function ReviewCvePage({
  params,
}: {
  params: Promise<{ cveId: string }>;
}) {
  const { cveId } = await params;
  const bundle = INITIAL_CVE_BUNDLES.find(
    (b) => b.cve.cve_id.toUpperCase() === cveId.toUpperCase()
  );

  const jsonLd = bundle
    ? {
        "@context": "https://schema.org",
        "@type": "TechArticle",
        headline: `${bundle.cve.cve_id}: ${bundle.cve.title}`,
        description: bundle.cve.description,
        datePublished: bundle.cve.published_at,
        dateModified: bundle.cve.modified_at,
        url: `${SITE_URL}/review/${bundle.cve.cve_id}/`,
        keywords: [
          bundle.cve.cve_id,
          ...bundle.affected_packages.map((p) => p.ecosystem),
          ...bundle.affected_packages.map((p) => p.package_name),
        ].join(", "),
        publisher: {
          "@type": "Organization",
          name: "PatchPilot",
          url: `${SITE_URL}/`,
        },
      }
    : null;

  return (
    <>
      {jsonLd && (
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
        />
      )}
      {bundle && (
        <section className="sr-only" aria-label={`${bundle.cve.cve_id} Summary`}>
          <h1>
            {bundle.cve.cve_id} — {bundle.cve.title}
          </h1>
          <p>{bundle.cve.description}</p>
          <ul>
            {bundle.affected_packages.map((pkg) => (
              <li key={pkg.id}>
                {pkg.ecosystem} package {pkg.package_name} ({pkg.vulnerable_range})
                {pkg.fixed_version ? ` fixed in ${pkg.fixed_version}` : ""}
              </li>
            ))}
          </ul>
        </section>
      )}
      <ReviewConsole initialCveId={cveId} />
    </>
  );
}
