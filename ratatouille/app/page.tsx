import { Suspense } from "react";
import { AnalystDashboard } from "@/components/analyst-dashboard";
import { cti } from "@/lib/cti";
import { getEnrichedVulns } from "@/lib/cve";

const VALID_VIEWS = ["overview", "ttps", "vulns", "iocs", "intel", "sources"] as const;
type ValidView = (typeof VALID_VIEWS)[number];

async function Dashboard({
  searchParams,
}: {
  searchParams?: Promise<{ campaign?: string; view?: string }>;
}) {
  const params = (await searchParams) ?? {};
  const initialCampaignId = cti.campaigns.some((row) => row.campaign_id === params.campaign)
    ? params.campaign
    : undefined;
  const initialView = (VALID_VIEWS as readonly string[]).includes(params.view ?? "")
    ? (params.view as ValidView)
    : undefined;

  const { enriched, fetchedAt } = await getEnrichedVulns(cti.vulnerabilities);
  return (
    <AnalystDashboard
      data={cti}
      enrichedVulns={enriched}
      liveFetchedAt={fetchedAt}
      initialCampaignId={initialCampaignId}
      initialView={initialView}
    />
  );
}

/** Static shell with params and live CVE enrichment streamed in via Suspense. */
export default function Home({
  searchParams,
}: {
  searchParams?: Promise<{ campaign?: string; view?: string }>;
}) {
  return (
    <Suspense fallback={<div className="mx-auto w-full max-w-7xl px-6 py-8">Loading triage…</div>}>
      <Dashboard searchParams={searchParams} />
    </Suspense>
  );
}
