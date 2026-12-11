"""Finding schema and loaders for every input SecureFlow accepts.

Inputs:
  data/vulnerability_scans.csv     our real dataset (Bandit + pip-audit on PyGoat)
  data/ps09_vulnerability_scans.csv  the organizers' S&P file, if present (column names guessed loosely)
  *.sarif                          any SARIF 2.1 file
  mcp_lab/attacks/*.json           registered multi-turn agent attacks (SF-AGENT-*)
"""
from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from app.core.paths import DATA, LAB, ROOT

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unrated": 0}


@dataclass
class Finding:
    finding_id: str
    finding_type: str          # code | dependency | agent
    scanner: str
    rule_id: str
    severity: str
    affected_file: str         # path relative to project root
    title: str
    description: str = ""
    cwe: str = ""
    cve_id: str = ""
    line: int | None = None
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    status: str = "open"
    detected_at: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def load_dataset_csv(path: Path) -> list[Finding]:
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out.append(Finding(
                finding_id=r["finding_id"], finding_type=r["finding_type"], scanner=r["scanner"],
                rule_id=r["rule_id"], severity=r["severity"], affected_file=r["affected_file"],
                title=r["title"], description=r["description"], cwe=r["cwe"], cve_id=r["cve_id"],
                line=_int(r["line"]), package=r["package"], installed_version=r["installed_version"],
                fixed_version=r["fixed_version"], status=r["status"], detected_at=r["detected_at"],
                extra={"in_cisa_kev": r.get("in_cisa_kev", "no"), "aliases": r.get("aliases", "")},
            ))
    return out


def _pick(row: dict, *names: str) -> str:
    low = {k.lower().strip(): v for k, v in row.items() if k}
    for n in names:
        if n in low and low[n]:
            return str(low[n]).strip()
    return ""


def load_ps09_csv(path: Path) -> list[Finding]:
    """Tolerant loader for the organizers' file; their exact columns are unknown to us."""
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        for i, r in enumerate(csv.DictReader(f), 1):
            cve = _pick(r, "cve", "cve_id", "cve id")
            out.append(Finding(
                finding_id=_pick(r, "id", "vuln_id", "finding_id", "record_id") or f"PS09-{i:04d}",
                finding_type="dependency" if _pick(r, "package", "dependency", "component") else "code",
                scanner=_pick(r, "scanner", "tool", "source") or "ps09",
                rule_id=_pick(r, "rule_id", "rule", "cwe") or cve or "unknown",
                severity=(_pick(r, "severity", "risk") or "Unrated").capitalize(),
                affected_file=_pick(r, "affected_file", "affected_files", "file", "file_path", "path"),
                title=_pick(r, "title", "name", "vulnerability", "description")[:120] or cve,
                description=_pick(r, "description", "details", "summary"),
                cwe=_pick(r, "cwe", "cwe_id"), cve_id=cve, line=_int(_pick(r, "line", "line_number")),
                package=_pick(r, "package", "dependency", "component"),
                status=_pick(r, "status", "state") or "open",
                detected_at=_pick(r, "detected_at", "date", "discovered", "created_at"),
            ))
    return out


def load_sarif(path: Path) -> list[Finding]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for run in data.get("runs", []):
        tool = run.get("tool", {}).get("driver", {}).get("name", "sarif")
        for i, res in enumerate(run.get("results", []), 1):
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            level = res.get("level", "warning")
            props = res.get("properties", {})
            out.append(Finding(
                finding_id=props.get("finding_id") or f"SARIF-{tool}-{i:04d}",
                finding_type=props.get("finding_type", "code"), scanner=tool,
                rule_id=res.get("ruleId", "unknown"),
                severity=props.get("severity") or {"error": "High", "warning": "Medium", "note": "Low"}.get(level, "Unrated"),
                affected_file=loc.get("artifactLocation", {}).get("uri", ""),
                title=res.get("message", {}).get("text", "")[:120],
                description=res.get("message", {}).get("text", ""),
                cwe=props.get("cwe", ""), line=loc.get("region", {}).get("startLine"),
            ))
    return out


def load_agent_attacks() -> list[Finding]:
    out = []
    for p in sorted((LAB / "attacks").glob("SF-AGENT-*.json")):
        a = json.loads(p.read_text(encoding="utf-8"))
        out.append(Finding(
            finding_id=a["id"], finding_type="agent", scanner="secureflow-redteam",
            rule_id=a["id"], severity=a["severity"], affected_file=a["target_file"],
            title=a["title"], description=a["description"], cwe=a["cwe"],
            extra={"attack_file": str(p.relative_to(ROOT))},
        ))
    return out


def load_all() -> dict[str, Finding]:
    found: list[Finding] = []
    ours = DATA / "vulnerability_scans.csv"
    if ours.exists():
        found += load_dataset_csv(ours)
    ps09 = DATA / "ps09_vulnerability_scans.csv"
    if ps09.exists():
        found += load_ps09_csv(ps09)
    found += load_agent_attacks()
    return {f.finding_id: f for f in found}


def to_sarif(findings: list[Finding]) -> dict:
    """Write findings back out as SARIF 2.1 (used for the red-team report)."""
    level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "secureflow-redteam", "rules": [
                {"id": f.rule_id, "shortDescription": {"text": f.title}} for f in findings]}},
            "results": [{
                "ruleId": f.rule_id, "level": level.get(f.severity, "warning"),
                "message": {"text": f.description},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.affected_file}}}],
                "properties": {"finding_id": f.finding_id, "finding_type": f.finding_type,
                               "severity": f.severity, "cwe": f.cwe},
            } for f in findings],
        }],
    }
