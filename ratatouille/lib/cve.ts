import { cacheLife } from "next/cache";
import type { Vulnerability } from "@/lib/cti";

/** Live enrichment for a snapshot CVE. Snapshot remains source of truth. */
export type EnrichedVuln = {
  cveId: string;
  snapshot: Vulnerability;
  nvdDescription: string | null;
  nvdCvss: number | null;
  nvdPublished: string | null;
  kev: {
    inKev: boolean;
    dateAdded: string | null;
    dueDate: string | null;
    ransomwareUse: string | null;
  };
  epss: {
    score: number | null;
    percentile: number | null;
    date: string | null;
  };
};

type NvdItem = {
  cve?: {
    id?: string;
    descriptions?: { lang?: string; value?: string }[];
    published?: string;
    metrics?: {
      cvssMetricV31?: { cvssData?: { baseScore?: number } }[];
      cvssMetricV30?: { cvssData?: { baseScore?: number } }[];
    };
  };
};

type KevFile = {
  vulnerabilities?: {
    cveID?: string;
    dateAdded?: string;
    dueDate?: string;
    knownRansomwareCampaignUse?: string;
  }[];
};

type EpssFile = {
  data?: { cve?: string; epss?: string; percentile?: string; date?: string }[];
};

/** Fetch NVD details for up to 100 CVEs. Cached daily. Falls back to empty on error. */
export async function getNvdMap(cveIds: string[]): Promise<Map<string, NvdItem["cve"]>> {
  "use cache";
  cacheLife("days");

  const result = new Map<string, NvdItem["cve"]>();
  if (cveIds.length === 0) return result;
  try {
    const params = new URLSearchParams({ cveIds: cveIds.slice(0, 100).join(",") });
    const response = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?${params.toString()}`,
      { headers: { Accept: "application/json" } },
    );
    if (!response.ok) return result;
    const body = (await response.json()) as { vulnerabilities?: NvdItem[] };
    for (const item of body.vulnerabilities ?? []) {
      if (item.cve?.id) result.set(item.cve.id, item.cve);
    }
  } catch {
    return result;
  }
  return result;
}

/** Fetch CISA KEV catalog once daily. Falls back to empty on error. */
export async function getKevMap(): Promise<
  Map<string, { dateAdded: string | null; dueDate: string | null; ransomwareUse: string | null }>
> {
  "use cache";
  cacheLife("days");

  const result = new Map<
    string,
    { dateAdded: string | null; dueDate: string | null; ransomwareUse: string | null }
  >();
  try {
    const response = await fetch(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      { headers: { Accept: "application/json" } },
    );
    if (!response.ok) return result;
    const body = (await response.json()) as KevFile;
    for (const entry of body.vulnerabilities ?? []) {
      if (!entry.cveID) continue;
      result.set(entry.cveID, {
        dateAdded: entry.dateAdded ?? null,
        dueDate: entry.dueDate ?? null,
        ransomwareUse: entry.knownRansomwareCampaignUse ?? null,
      });
    }
  } catch {
    return result;
  }
  return result;
}

/** Fetch EPSS scores for a batch. Cached daily. Falls back to empty on error. */
export async function getEpssMap(
  cveIds: string[],
): Promise<Map<string, { score: number | null; percentile: number | null; date: string | null }>> {
  "use cache";
  cacheLife("days");

  const result = new Map<
    string,
    { score: number | null; percentile: number | null; date: string | null }
  >();
  if (cveIds.length === 0) return result;
  try {
    const params = new URLSearchParams({ cve: cveIds.slice(0, 100).join(",") });
    const response = await fetch(`https://api.first.org/data/v1/epss?${params.toString()}`, {
      headers: { Accept: "application/json" },
    });
    if (!response.ok) return result;
    const body = (await response.json()) as EpssFile;
    for (const entry of body.data ?? []) {
      if (!entry.cve) continue;
      const score = entry.epss ? Number(entry.epss) : null;
      const percentile = entry.percentile ? Number(entry.percentile) : null;
      result.set(entry.cve, {
        score: Number.isFinite(score) ? score : null,
        percentile: Number.isFinite(percentile) ? percentile : null,
        date: entry.date ?? null,
      });
    }
  } catch {
    return result;
  }
  return result;
}

/** Combine snapshot CVEs with live NVD, KEV, and EPSS. Never throws. */
export async function getEnrichedVulns(
  snapshot: Vulnerability[],
): Promise<{ enriched: EnrichedVuln[]; fetchedAt: string | null }> {
  "use cache";
  cacheLife("days");

  const ids = snapshot.map((row) => row.cve_id);
  const fetchedAt = new Date().toISOString();
  try {
    const [nvd, kev, epss] = await Promise.all([
      getNvdMap(ids),
      getKevMap(),
      getEpssMap(ids),
    ]);
    const enriched = snapshot.map((row) => {
      const live = nvd.get(row.cve_id);
      const english = live?.descriptions?.find((item) => item.lang === "en")?.value ?? null;
      const v31 = live?.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ?? null;
      const v30 = live?.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ?? null;
      const kevEntry = kev.get(row.cve_id) ?? null;
      const epssEntry = epss.get(row.cve_id) ?? null;
      return {
        cveId: row.cve_id,
        snapshot: row,
        nvdDescription: english,
        nvdCvss: v31 ?? v30,
        nvdPublished: live?.published ?? null,
        kev: {
          inKev: kevEntry !== null,
          dateAdded: kevEntry?.dateAdded ?? null,
          dueDate: kevEntry?.dueDate ?? null,
          ransomwareUse: kevEntry?.ransomwareUse ?? null,
        },
        epss: {
          score: epssEntry?.score ?? null,
          percentile: epssEntry?.percentile ?? null,
          date: epssEntry?.date ?? null,
        },
      };
    });
    return { enriched, fetchedAt };
  } catch {
    return {
      enriched: snapshot.map((row) => ({
        cveId: row.cve_id,
        snapshot: row,
        nvdDescription: null,
        nvdCvss: null,
        nvdPublished: null,
        kev: { inKev: false, dateAdded: null, dueDate: null, ransomwareUse: null },
        epss: { score: null, percentile: null, date: null },
      })),
      fetchedAt: null,
    };
  }
}
