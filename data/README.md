# SecureFlow dataset (real scanner output)

All findings are real: produced on 2026-12-11 by running real scanners on a real,
deliberately vulnerable app, OWASP PyGoat (MIT license, commit 2aa4cc1), copied to
sample_repo/pygoat. Nothing here is synthetic.

| File | What it is | Source |
|---|---|---|
| vulnerability_scans.csv | 429 unified findings, PS-09 style columns | built by ingest/build_dataset.py |
| raw/bandit.csv, raw/bandit.sarif | 130 SAST code findings (CWE mapped) | Bandit on sample_repo/pygoat |
| raw/pipaudit.json | 299 dependency advisories (289 with CVE ids) in 15 packages | pip-audit on pygoat/requirements.txt |
| raw/cisa_kev.csv | CISA Known Exploited Vulnerabilities catalog (2026-12-10) | github.com/cisagov/kev-data |

Rebuild: `python -I ingest/build_dataset.py .`

Notes
- Dependency rows have severity "Unrated": pip-audit reports no CVSS. The triage agent
  rates them, or we enrich from OSV (api.osv.dev) if that host is allowed.
- No finding matched the CISA KEV list (in_cisa_kev = no for all rows).
- The official S&P file ps09_vulnerability_scans.csv (200 synthetic rows) comes from
  the organizers. When we get it, the ingest parser must accept it too, because judges
  score "MVP completeness" on it.
