# Data

CSV and JSON in data are dual copies of the same dataset.

cti_dataset.json acts as a combined bundle.

Contents reflect the following composition:

Campaigns (2): C0024 SolarWinds Compromise, C0058 SharePoint ToolShell Exploitation

Sources (11): SRC-01 to SRC-11 - MITRE ATT&CK campaigns/APT29, Microsoft SharePoint report, CISA AA20-352A, NVD entries for 4 CVEs, SRC-07 synthetic QA fixtures

Actors (4): G0016 APT29, ACT-02 Storm-2603, ACT-03 Linen Typhoon

Techniques (8) + campaign_techniques (8 links): e.g. T1195.002 Supply Chain, T1553.002 Code Signing, T1087, all tied to C0024

Vulnerabilities (4) + campaign_vulnerabilities (4 links): CVE-2025-49704/49706/53770/53771 SharePoint RCE/auth issues, tied to C0058, mostly enrichment_status=pending_week2

Campaign_actors (4 links): C0024-attributed_to-G0016, C0058-reported_activity-ACT-02/03

Sector_exposure (8): Government, Consulting, etc. per campaign

Reports (4): campaign profiles/advisories for C0024/C0058

Indicators (10): all record_kind=synthetic, status=test_only - reserved .invalid/.example, 192.0.2.x/198.51.100.x/203.0.113.x, defanged hxxps://, dummy SHA256s. Fixtures only, no maliciousness asserted.


