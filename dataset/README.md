# Project 6 — AI-Assisted CTI Fusion & Analyst Dashboard
## Week 1 dataset and schema
This curated teaching dataset contains two real campaigns and public-source evidence, plus explicitly synthetic test indicators. The files are local CSV and JSON snapshots, not live feeds. The legacy offline explorer HTML has been removed; the current UI is the Next.js dashboard in `ratatouille/`. `schema.json` documents proposed tables, PKs and FKs. No AI, API integration or SQLite ingestion has been completed.

## Reproducibility and provenance
- Every evidence row references `sources.csv`; collection date is 2026-12-10. Blank or JSON null means unknown / not retrieved, not zero or false.
- `PUBLIC_SOURCE` is a local handling label, not a claim that the original publisher assigned TLP:CLEAR. `SYNTHETIC_TEST` identifies QA-only records. Confidence is a proposed student assessment of evidence support.
- Campaign time ranges are event periods, not source publication dates. Some source dates are unknown. CVSS values are Microsoft CNA CVSS 3.1 scores displayed in NVD, not NIST scores. Two CVSS values could not be retrieved. KEV and EPSS are intentionally null pending integration. Synthetic indicators are not evidence of compromise and have no real campaign link. Do not open defanged URLs or treat fixtures as malicious.
- `data/cti_dataset.json` is a custom normalized JSON export, not a STIX bundle. The official MITRE STIX 2.1 download is referenced in sources; `fetch_stix.py` extracts matching objects from an official pinned release when run with internet access. The original STIX file was not accessible in the build environment and has not been downloaded or validated here. Verify release availability and terms before redistribution.
- ATT&CK names and identifiers are attributed to MITRE. Other descriptions are short paraphrases of public sources. Consult original publishers for reuse terms. No full report content is redistributed.

## Run
Open `schema.html` in a browser (no server or internet required). For the official ATT&CK STIX subset, run `python fetch_stix.py` from this folder with internet access. This is an optional next action, not a completed collection step.

## Next week
Implement Python ingestion, validation and SQLite storage, then build the three Streamlit views. Add KEV / EPSS and source-linked AI later. Validate missing fields, duplicate IDs and relationships. For longitudinal graphs, collect dated snapshots rather than interpreting record counts as risk or prevalence.


## Explorer v0.2
Open `schema.html` to search the entire dataset, browse tables, or inspect the interactive ER diagram. Related records are based on explicit non-source foreign-key relations; no new evidence was collected.

## Publishing on GitHub
1. Create a new repository named `Nexus-CTI` using https://github.com/new. Choose visibility appropriate for the course and team.
2. Upload the extracted contents of this package to the root of the repository (not the ZIP itself), then commit.
3. To make the explorer accessible online, enable GitHub Pages in Settings → Pages → Deploy from a branch → main → / (root), if your account and repository visibility support Pages. `index.html` is the entry point. Use the actual URL displayed by GitHub after deployment; do not treat an expected URL as an active site.

The explorer is a static Week 1 prototype. No server, API token, or AI service is required. Source metadata and limitations are documented above.
