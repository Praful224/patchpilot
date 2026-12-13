import { ReviewConsole } from "@/components/ReviewConsole";

export default async function ReviewCvePage({
  params,
}: {
  params: Promise<{ cveId: string }>;
}) {
  const { cveId } = await params;
  return <ReviewConsole initialCveId={cveId} />;
}
