import dataset from "@/data/cti_dataset.json";

/** A single source entry. Blank strings mean unknown, not zero. */
export type Source = {
  source_id: string;
  publisher: string;
  title: string;
  source_url: string;
  publication_date: string;
  handling_label: string;
  collection_date: string;
};

/** Campaign identity and observed period. */
export type Campaign = {
  campaign_id: string;
  name: string;
  first_seen: string;
  last_seen: string;
  description: string;
  source_id: string;
  confidence: string;
  collection_date: string;
  handling_label: string;
  record_kind: string;
};

/** Threat actor identity. */
export type Actor = {
  actor_id: string;
  name: string;
  description: string;
  source_id: string;
  confidence: string;
  record_kind: string;
};

/** MITRE ATT&CK technique definition. */
export type Technique = {
  technique_id: string;
  name: string;
  tactic: string;
  source_id: string;
  confidence: string;
  record_kind: string;
};

export type CampaignActor = {
  link_id: string;
  campaign_id: string;
  actor_id: string;
  relationship: string;
  source_id: string;
  confidence: string;
};

export type CampaignTechnique = {
  link_id: string;
  campaign_id: string;
  technique_id: string;
  source_id: string;
  confidence: string;
};

export type SectorExposure = {
  record_id: string;
  campaign_id: string;
  sector: string;
  source_id: string;
  confidence: string;
};

export type Report = {
  report_id: string;
  campaign_id: string;
  title: string;
  summary: string;
  source_id: string;
  confidence: string;
};

export type Vulnerability = {
  cve_id: string;
  product: string;
  description: string;
  cvss: number | null;
  source_id: string;
  enrichment_status: string;
  record_kind: string;
};

export type CampaignVulnerability = {
  link_id: string;
  campaign_id: string;
  cve_id: string;
  relationship: string;
  source_id: string;
};

export type Indicator = {
  indicator_id: string;
  indicator_type: string;
  indicator_value: string;
  campaign_id: string;
  source_id: string;
  record_kind: string;
  status: string;
};

export type CtiDataset = {
  sources: Source[];
  campaigns: Campaign[];
  actors: Actor[];
  campaign_actors: CampaignActor[];
  techniques: Technique[];
  campaign_techniques: CampaignTechnique[];
  sector_exposure: SectorExposure[];
  reports: Report[];
  vulnerabilities: Vulnerability[];
  campaign_vulnerabilities: CampaignVulnerability[];
  indicators: Indicator[];
};

/** Static local snapshot. No live fetch. */
export const cti: CtiDataset = dataset as unknown as CtiDataset;

/** Display helper. Blank or null means unknown. */
export function display(value: unknown): string {
  if (value === null || value === undefined) return "Not available";
  const text = String(value).trim();
  if (text === "") return "Not available";
  return text;
}

/** Actors linked to a campaign via explicit FK links. */
export function actorsForCampaign(campaignId: string): Actor[] {
  const ids = new Set(
    cti.campaign_actors
      .filter((link) => link.campaign_id === campaignId)
      .map((link) => link.actor_id),
  );
  return cti.actors.filter((actor) => ids.has(actor.actor_id));
}

/** Techniques linked to a campaign via explicit FK links. */
export function techniquesForCampaign(campaignId: string): Technique[] {
  const ids = new Set(
    cti.campaign_techniques
      .filter((link) => link.campaign_id === campaignId)
      .map((link) => link.technique_id),
  );
  return cti.techniques.filter((technique) => ids.has(technique.technique_id));
}

/** Vulnerabilities linked to a campaign via explicit FK links. */
export function vulnerabilitiesForCampaign(
  campaignId: string,
): Vulnerability[] {
  const ids = new Set(
    cti.campaign_vulnerabilities
      .filter((link) => link.campaign_id === campaignId)
      .map((link) => link.cve_id),
  );
  return cti.vulnerabilities.filter((vuln) => ids.has(vuln.cve_id));
}

/** Sectors reported for a campaign. Counts are exposure records, not prevalence. */
export function sectorsForCampaign(campaignId: string): SectorExposure[] {
  return cti.sector_exposure.filter(
    (row) => row.campaign_id === campaignId,
  );
}

/** Reports for a campaign. */
export function reportsForCampaign(campaignId: string): Report[] {
  return cti.reports.filter((row) => row.campaign_id === campaignId);
}

/** Source lookup for provenance badges. */
export function sourceById(sourceId: string): Source | undefined {
  return cti.sources.find((row) => row.source_id === sourceId);
}
