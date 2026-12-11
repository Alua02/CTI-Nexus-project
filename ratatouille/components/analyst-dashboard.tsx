'use client';

import { useEffect, useMemo, useState } from "react";
import {
  RiArrowRightLine,
  RiBuildingLine,
  RiCheckLine,
  RiCrosshair2Line,
  RiDashboardLine,
  RiDatabase2Line,
  RiFileCopyLine,
  RiFileTextLine,
  RiFingerprintLine,
  RiGhostLine,
  RiMenuFoldLine,
  RiMenuUnfoldLine,
  RiSearchLine,
  RiShieldKeyholeLine,
  RiTargetLine,
} from "@remixicon/react";
import { Button } from "@/components/ui/button";
import { SearchPalette } from "@/components/search-palette";
import {
  actorsForCampaign,
  display,
  reportsForCampaign,
  sectorsForCampaign,
  sourceById,
  techniquesForCampaign,
  vulnerabilitiesForCampaign,
  type CtiDataset,
} from "@/lib/cti";
import type { EnrichedVuln } from "@/lib/cve";

type View = "overview" | "ttps" | "vulns" | "iocs" | "intel" | "sources";

const VIEWS: { id: View; label: string; icon: typeof RiDashboardLine }[] = [
  { id: "overview", label: "Overview", icon: RiDashboardLine },
  { id: "ttps", label: "TTPs", icon: RiCrosshair2Line },
  { id: "vulns", label: "CVEs", icon: RiShieldKeyholeLine },
  { id: "iocs", label: "IOCs", icon: RiFingerprintLine },
  { id: "intel", label: "Intel", icon: RiFileTextLine },
  { id: "sources", label: "Sources", icon: RiDatabase2Line },
];

function short(text: string, length = 140): string {
  if (text.length <= length) return text;
  return `${text.slice(0, length)}...`;
}

/** Analyst console. SSR renders campaign from URL or C0024 overview. URL sync runs client-only. */
export function AnalystDashboard({
  data,
  enrichedVulns,
  liveFetchedAt,
  initialCampaignId,
  initialView,
}: {
  data: CtiDataset;
  enrichedVulns: EnrichedVuln[];
  liveFetchedAt: string | null;
  initialCampaignId?: string;
  initialView?: View;
}) {
  const [campaignId, setCampaignId] = useState(
    initialCampaignId ?? data.campaigns[0]?.campaign_id ?? "",
  );
  const [view, setView] = useState<View>(initialView ?? "overview");
  const [navOpen, setNavOpen] = useState(true);
  const [copied, setCopied] = useState("");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");

  const campaign = useMemo(
    () => data.campaigns.find((row) => row.campaign_id === campaignId),
    [data.campaigns, campaignId],
  );

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    params.set("campaign", campaignId);
    params.set("view", view);
    window.history.replaceState(null, "", `?${params.toString()}`);
  }, [campaignId, view]);

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key === "/" && !paletteOpen) {
        event.preventDefault();
        setPaletteQuery("");
        setPaletteOpen(true);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [paletteOpen]);

  const enrichedById = useMemo(() => {
    const map = new Map<string, EnrichedVuln>();
    for (const row of enrichedVulns) map.set(row.cveId, row);
    return map;
  }, [enrichedVulns]);

  const actors = useMemo(
    () => (campaign ? actorsForCampaign(campaign.campaign_id) : []),
    [campaign],
  );
  const techniques = useMemo(
    () => (campaign ? techniquesForCampaign(campaign.campaign_id) : []),
    [campaign],
  );
  const vulns = useMemo(() => {
    if (!campaign) return [];
    const snapshot = vulnerabilitiesForCampaign(campaign.campaign_id);
    return snapshot.map((row) => enrichedById.get(row.cve_id) ?? null).filter((row) => row !== null);
  }, [campaign, enrichedById]);
  const sectors = useMemo(
    () => (campaign ? sectorsForCampaign(campaign.campaign_id) : []),
    [campaign],
  );
  const reports = useMemo(
    () => (campaign ? reportsForCampaign(campaign.campaign_id) : []),
    [campaign],
  );

  function copyValue(id: string, value: string) {
    try {
      void navigator.clipboard?.writeText(value);
      setCopied(id);
      window.setTimeout(() => setCopied(""), 1200);
    } catch {
      setCopied("");
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 px-4 py-6 lg:flex-row lg:gap-6 lg:px-6 lg:py-8">
      <aside
        className={`shrink-0 rounded-2xl border transition-all ${
          navOpen ? "w-full lg:w-64 lg:p-5 p-4" : "w-[68px] p-2"
        } lg:sticky lg:top-4 h-fit`}
      >
        <Button
          variant="outline"
          size="sm"
          className={navOpen ? "w-full" : "mx-auto flex h-10 w-10 justify-center px-0"}
          onClick={() => setNavOpen(!navOpen)}
          aria-expanded={navOpen}
          aria-label={navOpen ? "Collapse navigation" : "Expand navigation"}
          title={navOpen ? "Collapse" : "Expand"}
        >
          {navOpen ? <RiMenuFoldLine size={22} /> : <RiMenuUnfoldLine size={22} />}
        </Button>

        {navOpen ? (
          <div className="mt-5 flex flex-col gap-3">
            <p className="flex items-center gap-2 px-1 text-xs text-muted-foreground">
              <RiTargetLine size={17} aria-hidden /> Campaign
            </p>
            {data.campaigns.map((row) => (
              <button
                key={row.campaign_id}
                onClick={() => setCampaignId(row.campaign_id)}
                aria-pressed={row.campaign_id === campaignId}
                className={`rounded-xl border p-4 text-left leading-loose ${
                  row.campaign_id === campaignId
                    ? "border-primary bg-muted/50"
                    : "hover:bg-muted/30"
                }`}
              >
                <div className="mb-1.5 font-mono text-xs text-muted-foreground">
                  {row.campaign_id}
                </div>
                <div className="text-[15px] font-medium leading-snug">{row.name}</div>
              </button>
            ))}
          </div>
        ) : null}

        <nav
          className={
            navOpen
              ? "mt-5 flex flex-col gap-2"
              : "mt-4 flex flex-col items-center gap-3"
          }
          aria-label="Dashboard views"
        >
          {VIEWS.map((item) => {
            const Icon = item.icon;
            return (
              <Button
                key={item.id}
                variant={view === item.id ? "default" : "ghost"}
                className={
                  navOpen
                    ? "min-h-11 justify-start gap-3 px-3 py-2.5 leading-relaxed"
                    : "h-11 w-11 justify-center px-0 py-0"
                }
                onClick={() => setView(item.id)}
                aria-label={item.label}
                title={item.label}
              >
                <Icon size={22} aria-hidden />
                {navOpen ? item.label : null}
              </Button>
            );
          })}
        </nav>
      </aside>

      <main className="flex min-w-0 flex-1 flex-col gap-8 leading-relaxed">
        <header className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-medium tracking-tight text-foreground">
              {campaign?.name ?? "Triage"}
            </h1>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {campaign?.campaign_id} | {display(campaign?.first_seen)} to{" "}
              {display(campaign?.last_seen)}
            </p>
          </div>
          <Button
            variant="outline"
            className="gap-2"
            onClick={() => {
              setPaletteQuery("");
              setPaletteOpen(true);
            }}
            aria-label="Open global search"
          >
            <RiSearchLine size={20} aria-hidden /> Search
            <kbd className="rounded border px-1 text-xs">/</kbd>
          </Button>
        </header>

        <p className="text-xs text-muted-foreground">
          Snapshot 2026-12-10. Live CVE enrichment cached daily
          {liveFetchedAt ? `, fetched ${liveFetchedAt.slice(0, 10)}` : ", offline, snapshot only"}. Blank
          is unknown. Synthetic IOCs are test fixtures.
        </p>

        {campaign ? (
          <section className="rounded-2xl border p-7 md:p-8">
            <p className="text-[15px] leading-7 text-muted-foreground">
              {short(display(campaign.description))}
            </p>
            <details className="mt-4 text-sm">
              <summary className="cursor-pointer text-muted-foreground">Details</summary>
              <p className="mt-3 leading-7">{display(campaign.description)}</p>
              <p className="mt-2 font-mono text-xs">
                {campaign.campaign_id} | {sourceById(campaign.source_id)?.publisher ?? campaign.source_id}
              </p>
            </details>
          </section>
        ) : null}

        {view === "overview" ? (
          <div className="grid gap-6 lg:grid-cols-3">
            <section className="rounded-2xl border p-6 md:p-7">
              <h2 className="flex items-center gap-2 font-semibold">
                <RiGhostLine size={22} aria-hidden /> Actors
              </h2>
              <div className="mt-5 flex flex-col gap-6">
                {actors.map((row) => (
                  <div key={row.actor_id} className="leading-6">
                    <div className="flex items-baseline justify-between gap-3">
                      <span className="font-medium">{row.name}</span>
                      <span className="font-mono text-xs text-muted-foreground">{row.actor_id}</span>
                    </div>
                    <p className="mt-2 text-sm leading-6 text-muted-foreground">
                      {short(display(row.description))}
                    </p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      {sourceById(row.source_id)?.publisher ?? row.source_id}
                    </p>
                  </div>
                ))}
              </div>
            </section>

            <section className="rounded-2xl border p-6 md:p-7">
              <h2 className="flex items-center gap-2 font-semibold">
                <RiCrosshair2Line size={22} aria-hidden /> TTPs
              </h2>
              <div className="mt-5 flex flex-col gap-5">
                {techniques.slice(0, 5).map((row) => (
                  <div key={row.technique_id} className="text-sm leading-6">
                    <span className="font-mono">{row.technique_id}</span> {row.name}
                    <div className="mt-0.5 text-xs leading-5 text-muted-foreground">
                      {display(row.tactic)}
                    </div>
                  </div>
                ))}
              </div>
              <Button variant="outline" size="sm" className="mt-5 gap-1" onClick={() => setView("ttps")}>
                Matrix <RiArrowRightLine size={20} aria-hidden />
              </Button>
            </section>

            <section className="rounded-2xl border p-6 md:p-7">
              <h2 className="flex items-center gap-2 font-semibold">
                <RiBuildingLine size={22} aria-hidden /> Impact
              </h2>
              <div className="mt-5 flex flex-wrap gap-2.5">
                {sectors.map((row) => (
                  <span key={row.record_id} className="rounded-full border px-3.5 py-1.5 text-sm leading-6">
                    {row.sector}
                  </span>
                ))}
              </div>
              <div className="mt-5 flex flex-col gap-3 text-sm leading-6">
                {vulns.map((row) => (
                  <div key={row.cveId} className="flex items-center justify-between gap-3">
                    <span className="font-mono">{row.cveId}</span>
                    <span className="flex items-center gap-2 font-mono text-xs">
                      {row.snapshot.cvss ?? "pending"}
                      {row.kev.inKev ? <span className="rounded bg-red-100 px-1 text-red-900 dark:bg-red-900/40 dark:text-red-200">KEV</span> : null}
                    </span>
                  </div>
                ))}
                {vulns.length === 0 ? (
                  <p className="leading-6 text-muted-foreground">No linked CVEs.</p>
                ) : null}
              </div>
            </section>
          </div>
        ) : null}

        {view === "ttps" ? (
          <section className="rounded-2xl border p-6">
            <h2 className="flex items-center gap-2 font-semibold">
              <RiCrosshair2Line size={22} aria-hidden /> Techniques ({techniques.length})
            </h2>
            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {techniques.map((row) => (
                <div key={row.technique_id} className="rounded-xl border p-4 leading-6">
                  <div className="font-mono text-sm">{row.technique_id}</div>
                  <div className="mt-1 font-medium">{row.name}</div>
                  <div className="mt-1 text-sm text-muted-foreground">{display(row.tactic)}</div>
                  <div className="mt-1 text-xs text-muted-foreground">
                    {sourceById(row.source_id)?.publisher ?? row.source_id}
                  </div>
                </div>
              ))}
            </div>
          </section>
        ) : null}

        {view === "vulns" ? (
          <section className="rounded-2xl border p-6">
            <h2 className="flex items-center gap-2 font-semibold">
              <RiShieldKeyholeLine size={22} aria-hidden /> CVEs ({vulns.length})
            </h2>
            <p className="mt-2 text-sm leading-6 text-muted-foreground">
              Snapshot CVSS preserved. Live NVD, KEV, and EPSS shown as enrichment when available.
            </p>
            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {vulns.map((row) => (
                <div key={row.cveId} className="rounded-xl border p-4 leading-6">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="font-mono font-medium">{row.cveId}</span>
                    <span className="font-mono text-sm">{row.snapshot.cvss ?? "pending"}</span>
                  </div>
                  <div className="mt-1 text-sm">{display(row.snapshot.product)}</div>
                  <p className="mt-1 text-sm text-muted-foreground">
                    {short(display(row.nvdDescription ?? row.snapshot.description))}
                  </p>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
                    {row.kev.inKev ? (
                      <span className="rounded bg-red-100 px-2 py-0.5 text-red-900 dark:bg-red-900/40 dark:text-red-200">
                        KEV{row.kev.dateAdded ? ` since ${row.kev.dateAdded}` : ""}
                      </span>
                    ) : (
                      <span className="rounded border px-2 py-0.5 text-muted-foreground">Not in KEV</span>
                    )}
                    <span className="rounded border px-2 py-0.5">
                      EPSS {row.epss.score !== null ? row.epss.score.toFixed(4) : "unknown"}
                      {row.epss.percentile !== null ? ` p${row.epss.percentile.toFixed(2)}` : ""}
                    </span>
                    {row.nvdCvss !== null ? (
                      <span className="rounded border px-2 py-0.5">NVD {row.nvdCvss.toFixed(1)}</span>
                    ) : null}
                  </div>
                  <p className="mt-2 text-xs text-muted-foreground">
                    Snapshot: {display(row.snapshot.enrichment_status)} |{" "}
                    {sourceById(row.snapshot.source_id)?.publisher ?? row.snapshot.source_id}
                  </p>
                </div>
              ))}
            </div>
          </section>
        ) : null}

        {view === "iocs" ? (
          <section className="rounded-2xl border p-6">
            <h2 className="flex items-center gap-2 font-semibold">
              <RiFingerprintLine size={22} aria-hidden /> IOCs, test only
            </h2>
            <p className="mt-2 rounded-lg bg-amber-100 p-3 text-sm leading-6 text-amber-900 dark:bg-amber-900/30 dark:text-amber-200">
              Synthetic fixtures. Do not treat as malicious.
            </p>
            <div className="mt-5 overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-muted-foreground">
                  <tr>
                    <th className="py-3 pr-4">Type</th>
                    <th className="py-3 pr-4">Value</th>
                    <th className="py-3">Copy</th>
                  </tr>
                </thead>
                <tbody>
                  {data.indicators.map((row) => (
                    <tr key={row.indicator_id} className="border-t">
                      <td className="py-3 pr-4">{row.indicator_type}</td>
                      <td className="break-all py-3 pr-4 font-mono">{row.indicator_value}</td>
                      <td className="py-3">
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={`Copy ${row.indicator_value}`}
                          title="Copy indicator value"
                          onClick={() => copyValue(row.indicator_id, row.indicator_value)}
                        >
                          {copied === row.indicator_id ? (
                            <RiCheckLine size={20} aria-hidden />
                          ) : (
                            <RiFileCopyLine size={20} aria-hidden />
                          )}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ) : null}

        {view === "intel" ? (
          <div className="grid gap-6 lg:grid-cols-2">
            <section className="rounded-2xl border p-6">
              <h2 className="flex items-center gap-2 font-semibold">
                <RiBuildingLine size={22} aria-hidden /> Sectors
              </h2>
              <div className="mt-4 flex flex-wrap gap-2">
                {sectors.map((row) => (
                  <span key={row.record_id} className="rounded-full border px-3 py-1 text-sm">
                    {row.sector}
                  </span>
                ))}
              </div>
            </section>
            <section className="rounded-2xl border p-6">
              <h2 className="flex items-center gap-2 font-semibold">
                <RiFileTextLine size={22} aria-hidden /> Reports
              </h2>
              <div className="mt-4 flex flex-col gap-4">
                {reports.map((row) => (
                  <div key={row.report_id} className="leading-6">
                    <div className="font-medium">{row.title}</div>
                    <p className="mt-1 text-sm text-muted-foreground">{short(display(row.summary))}</p>
                  </div>
                ))}
              </div>
            </section>
          </div>
        ) : null}

        {view === "sources" ? (
          <section className="rounded-2xl border p-6">
            <h2 className="flex items-center gap-2 font-semibold">
              <RiDatabase2Line size={22} aria-hidden /> Sources
            </h2>
            <div className="mt-5 grid gap-4 md:grid-cols-2">
              {data.sources.map((row) => (
                <div key={row.source_id} className="rounded-xl border p-4 leading-6">
                  <div className="font-mono text-sm">{row.source_id}</div>
                  <div className="mt-1 font-medium">{row.title}</div>
                  <div className="text-sm text-muted-foreground">{display(row.publisher)}</div>
                  {row.source_url ? (
                    <a href={row.source_url} target="_blank" rel="noopener noreferrer" className="mt-2 inline-block text-sm underline">
                      Open
                    </a>
                  ) : null}
                </div>
              ))}
            </div>
          </section>
        ) : null}
      </main>

      {paletteOpen ? (
        <SearchPalette
          data={data}
          query={paletteQuery}
          onQuery={setPaletteQuery}
          onClose={() => setPaletteOpen(false)}
          onSelect={(selection) => {
            if (selection.kind === "campaign") {
              setCampaignId(selection.campaignId);
              setView(selection.view);
            } else {
              if (selection.campaignId) setCampaignId(selection.campaignId);
              setView(selection.view);
            }
            setPaletteOpen(false);
          }}
        />
      ) : null}
    </div>
  );
}
