'use client';

import { useEffect, useMemo, useRef } from "react";
import { RiCloseLine, RiSearchLine } from "@remixicon/react";
import { Button } from "@/components/ui/button";
import type { CtiDataset } from "@/lib/cti";

export type PaletteSelection =
  | { kind: "campaign"; campaignId: string; view: "overview" }
  | { kind: "view"; view: "overview" | "ttps" | "vulns" | "iocs" | "intel" | "sources"; campaignId?: string };

function rowText(values: unknown[]): string {
  return values.map((value) => String(value ?? "").toLowerCase()).join(" ");
}

/** Global search dialog with dimmed backdrop and live filtering. */
export function SearchPalette({
  data,
  query,
  onQuery,
  onClose,
  onSelect,
}: {
  data: CtiDataset;
  query: string;
  onQuery: (value: string) => void;
  onClose: () => void;
  onSelect: (selection: PaletteSelection) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    previousFocus.current = document.activeElement as HTMLElement | null;
    const timer = window.setTimeout(() => inputRef.current?.focus(), 0);
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") onClose();
      if (event.key === "Tab" && panelRef.current) {
        const items = panelRef.current.querySelectorAll<HTMLElement>(
          'button, input, a[href]',
        );
        if (items.length === 0) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    }
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("keydown", onKey);
      previousFocus.current?.focus?.();
    };
  }, [onClose]);

  const normalized = query.trim().toLowerCase();
  const results = useMemo(() => {
    if (normalized === "") return null;
    function hit(values: unknown[]): boolean {
      return rowText(values).includes(normalized);
    }
    return {
      campaigns: data.campaigns.filter((row) =>
        hit([row.campaign_id, row.name, row.description]),
      ),
      actors: data.actors.filter((row) =>
        hit([row.actor_id, row.name, row.description]),
      ).slice(0, 5),
      techniques: data.techniques.filter((row) =>
        hit([row.technique_id, row.name, row.tactic]),
      ).slice(0, 5),
      vulns: data.vulnerabilities.filter((row) =>
        hit([row.cve_id, row.product, row.description]),
      ).slice(0, 5),
      indicators: data.indicators.filter((row) =>
        hit([row.indicator_id, row.indicator_type, row.indicator_value]),
      ).slice(0, 5),
      reports: data.reports.filter((row) =>
        hit([row.report_id, row.title, row.summary])
      ).slice(0, 4),
      sources: data.sources.filter((row) =>
        hit([row.source_id, row.publisher, row.title])
      ).slice(0, 4),
    };
  }, [data, normalized]);

  function campaignForActor(actorId: string): string | undefined {
    return data.campaign_actors.find((row) => row.actor_id === actorId)?.campaign_id;
  }

  function campaignForTechnique(techniqueId: string): string | undefined {
    return data.campaign_techniques.find((row) => row.technique_id === techniqueId)
      ?.campaign_id;
  }

  function campaignForVuln(cveId: string): string | undefined {
    return data.campaign_vulnerabilities.find((row) => row.cve_id === cveId)
      ?.campaign_id;
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center px-4 pt-24"
      role="dialog"
      aria-modal="true"
      aria-label="Global search"
    >
      <button aria-label="Close search" onClick={onClose} className="absolute inset-0 bg-black/60" />
      <div ref={panelRef} className="relative w-full max-w-2xl rounded-2xl border bg-background p-4 shadow-xl">
        <div className="relative">
          <RiSearchLine
            size={20}
            aria-hidden
            className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground"
          />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => onQuery(event.target.value)}
            placeholder="Search campaigns, TTPs, CVEs, IOCs..."
            aria-label="Search everything"
            className="w-full rounded-lg border py-2 pl-9 pr-9"
          />
          <button
            onClick={onClose}
            aria-label="Close"
            className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-muted-foreground hover:bg-muted"
          >
            <RiCloseLine size={20} aria-hidden />
          </button>
        </div>

        <div className="mt-3 max-h-[60vh] overflow-y-auto">
          {results === null ? (
            <div className="flex flex-col gap-2 text-sm text-muted-foreground">
              <p>Try APT29, SolarWinds, T1195.002, CVE-2025-53770.</p>
              <div className="flex flex-wrap gap-2">
                {data.campaigns.map((row) => (
                  <Button
                    key={row.campaign_id}
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      onSelect({ kind: "campaign", campaignId: row.campaign_id, view: "overview" })
                    }
                  >
                    {row.name}
                  </Button>
                ))}
              </div>
            </div>
          ) : (
            <div className="flex flex-col gap-4">
              <div>
                <p className="text-xs text-muted-foreground">Campaigns</p>
                {results.campaigns.map((row) => (
                  <button
                    key={row.campaign_id}
                    onClick={() =>
                      onSelect({ kind: "campaign", campaignId: row.campaign_id, view: "overview" })
                    }
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left hover:bg-muted/40"
                  >
                    <span>{row.name}</span>
                    <span className="font-mono text-xs">{row.campaign_id}</span>
                  </button>
                ))}
                {results.campaigns.length === 0 ? (
                  <p className="text-sm text-muted-foreground">No match.</p>
                ) : null}
              </div>

              <div>
                <p className="text-xs text-muted-foreground">Actors</p>
                {results.actors.map((row) => (
                  <button
                    key={row.actor_id}
                    onClick={() =>
                      onSelect({
                        kind: "view",
                        view: "overview",
                        campaignId: campaignForActor(row.actor_id),
                      })
                    }
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left hover:bg-muted/40"
                  >
                    <span>{row.name}</span>
                    <span className="font-mono text-xs">{row.actor_id}</span>
                  </button>
                ))}
              </div>

              <div>
                <p className="text-xs text-muted-foreground">Techniques</p>
                {results.techniques.map((row) => (
                  <button
                    key={row.technique_id}
                    onClick={() =>
                      onSelect({
                        kind: "view",
                        view: "ttps",
                        campaignId: campaignForTechnique(row.technique_id),
                      })
                    }
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left hover:bg-muted/40"
                  >
                    <span>
                      <span className="font-mono">{row.technique_id}</span> {row.name}
                    </span>
                  </button>
                ))}
              </div>

              <div>
                <p className="text-xs text-muted-foreground">CVEs</p>
                {results.vulns.map((row) => (
                  <button
                    key={row.cve_id}
                    onClick={() =>
                      onSelect({
                        kind: "view",
                        view: "vulns",
                        campaignId: campaignForVuln(row.cve_id),
                      })
                    }
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left hover:bg-muted/40"
                  >
                    <span className="font-mono">{row.cve_id}</span>
                    <span className="text-xs">{row.product}</span>
                  </button>
                ))}
              </div>

              <div>
                <p className="text-xs text-muted-foreground">Indicators</p>
                {results.indicators.map((row) => (
                  <button
                    key={row.indicator_id}
                    onClick={() => onSelect({ kind: "view", view: "iocs" })}
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left font-mono hover:bg-muted/40"
                  >
                    <span>{row.indicator_value}</span>
                    <span className="text-xs">{row.indicator_type}</span>
                  </button>
                ))}
              </div>

              <div>
                <p className="text-xs text-muted-foreground">Reports and sources</p>
                {results.reports.map((row) => (
                  <button
                    key={row.report_id}
                    onClick={() =>
                      onSelect({ kind: "view", view: "intel", campaignId: row.campaign_id })
                    }
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left hover:bg-muted/40"
                  >
                    <span>{row.title}</span>
                  </button>
                ))}
                {results.sources.map((row) => (
                  <button
                    key={row.source_id}
                    onClick={() => onSelect({ kind: "view", view: "sources" })}
                    className="mt-1 flex w-full items-center justify-between rounded-lg border p-2 text-left hover:bg-muted/40"
                  >
                    <span>{row.title}</span>
                    <span className="font-mono text-xs">{row.source_id}</span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
