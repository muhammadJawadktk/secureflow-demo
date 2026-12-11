"""Open a DRAFT pull request with the validated fix, or write a local PR bundle.

Real PR when GITHUB_TOKEN and GITHUB_REPO (owner/name) are set: the repo should be a
copy of this project, so file paths match. Token needs contents + pull requests write
on that one repo only. Without them, writes out/prs/<finding>/ with the diff and PR text.
"""
from __future__ import annotations

import base64
import os
import time

import requests

from app.core.paths import OUT

API = "https://api.github.com"


def _h():
    return {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


def pr_body(finding: dict, triage: str, fix: dict, validation: dict, diff: str) -> str:
    gates = "\n".join(f"- {'✅' if g['ok'] else '❌'} {g['gate']}: {g['detail']}" for g in validation["gates"])
    return f"""## SecureFlow fix for {finding['finding_id']} ({finding['severity']})

**Finding:** {finding['title']}
**Rule:** {finding['rule_id']} {finding.get('cwe') or ''} {finding.get('cve_id') or ''}
**File:** `{finding['affected_file']}`

### Why it is vulnerable
{triage}

### What changed
{fix.get('explanation', '')}

### Validation (passed on attempt {validation['attempt']})
{gates}

### Diff
```diff
{diff[:6000]}
```

Draft opened by SecureFlow. A human must review before merge.
"""


def open_pr(finding: dict, fix: dict, body: str) -> dict:
    branch = f"secureflow/{finding['finding_id'].lower()}-{int(time.time())}"
    title = f"[SecureFlow] {fix.get('summary') or 'Fix ' + finding['finding_id']}"
    token, repo = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_REPO")
    if not (token and repo):
        d = OUT / "prs" / finding["finding_id"]
        d.mkdir(parents=True, exist_ok=True)
        (d / "PR.md").write_text(f"# {title}\n\nbranch: {branch}\n\n{body}", encoding="utf-8")
        for f in fix.get("files", []):
            p = d / "files" / f["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f["content"], encoding="utf-8")
        return {"mode": "local", "title": title, "branch": branch, "url": str(d / "PR.md")}

    r = requests.get(f"{API}/repos/{repo}", headers=_h(), timeout=30)
    r.raise_for_status()
    base = r.json()["default_branch"]
    sha = requests.get(f"{API}/repos/{repo}/git/ref/heads/{base}", headers=_h(), timeout=30).json()["object"]["sha"]
    requests.post(f"{API}/repos/{repo}/git/refs", headers=_h(), timeout=30,
                  json={"ref": f"refs/heads/{branch}", "sha": sha}).raise_for_status()
    for f in fix.get("files", []):
        cur = requests.get(f"{API}/repos/{repo}/contents/{f['path']}", headers=_h(),
                           params={"ref": branch}, timeout=30)
        payload = {"message": f"SecureFlow: fix {finding['finding_id']} in {f['path']}", "branch": branch,
                   "content": base64.b64encode(f["content"].encode()).decode()}
        if cur.status_code == 200:
            payload["sha"] = cur.json()["sha"]
        requests.put(f"{API}/repos/{repo}/contents/{f['path']}", headers=_h(), json=payload, timeout=30).raise_for_status()
    pr = requests.post(f"{API}/repos/{repo}/pulls", headers=_h(), timeout=30,
                       json={"title": title, "head": branch, "base": base, "body": body, "draft": True})
    pr.raise_for_status()
    return {"mode": "github", "title": title, "branch": branch, "url": pr.json()["html_url"]}
