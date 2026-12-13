import { ReviewConsole } from "@/components/ReviewConsole";
import { INITIAL_CVE_BUNDLES } from "@/lib/mock-data";

export function generateStaticParams() {
  return INITIAL_CVE_BUNDLES.map((bundle) => ({
    cveId: bundle.cve.cve_id,
  }));
}

export default async function ReviewCvePage({
  params,
}: {
  params: Promise<{ cveId: string }>;
}) {
  const { cveId } = await params;
  return <ReviewConsole initialCveId={cveId} />;
}
