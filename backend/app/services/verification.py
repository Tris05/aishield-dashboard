"""Compare the scan of a pushed fix branch with the scan that the fixes were made from."""
from __future__ import annotations

import logging
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from . import packages

logger = logging.getLogger(__name__)

# Which scanner stage has to finish before "no longer reported" means anything.
STAGES = {
    "osv-scanner": "dependencies", "pip-audit": "dependencies", "npm-audit": "dependencies", "dependencies": "dependencies",
    "trivy": "infrastructure_scan", "trivy-config": "infrastructure_scan", "trivy-secret": "infrastructure_scan", "trivy-license": "infrastructure_scan",
    "bandit": "static_analysis", "semgrep": "static_analysis", "ai-security-rules": "static_analysis", "static-analysis": "static_analysis",
    "prompt-flow": "llm_security", "llm-security-static": "llm_security", "mcp-security": "mcp_security",
    "redteam": "redteam", "garak": "redteam",
    "gitleaks": "secrets_scan", "detect-secrets": "secrets_scan", "secret-patterns": "secrets_scan", "secrets": "secrets_scan",
}
FINISHED = {"completed", "not_applicable"}
IGNORED = {"coverage", "llm-runtime-coverage", "model-format-coverage"}
SERIOUS = {"critical", "high", "medium"}


def _findings(report: dict) -> list[dict]:
    return [x for x in report.get("findings", []) if isinstance(x, dict) and str(x.get("category")) not in IGNORED]


def _stage_states(report: dict) -> dict[str, str]:
    states = {str(x.get("module")): str(x.get("scan_status") or x.get("status")) for x in report.get("pipeline_status") or [] if isinstance(x, dict)}
    summary = report.get("execution_summary") or {}
    for item in summary.get("incomplete_stages") or []:
        states[str(item.get("module"))] = "incomplete"
    for item in summary.get("optional_stages_skipped") or []:
        states[str(item.get("module"))] = "skipped"
    return states


def _was_checked(finding: dict, states: dict[str, str]) -> bool:
    """Whether every tool that reported this finding finished in the other scan."""
    names = {str(x) for x in finding.get("source_scanners") or [finding.get("scanner")]}
    stages = {STAGES.get(name) for name in names}
    return None not in stages and all(states.get(str(stage)) in FINISHED for stage in stages)


def _key(finding: dict) -> tuple:
    """What stays the same when lines move. Two tools name one weakness differently, so the CWE comes first."""
    path = str(finding.get("path") or "")
    if packages.is_package_finding(finding):
        return ("package", path, packages.package_name(finding).lower(), packages.advisory(finding))
    if str(finding.get("category")) == "llm-runtime-security":
        return ("runtime", str(finding.get("rule_id")))
    if str(finding.get("category")) in {"secrets", "secret-exposure"} or finding.get("cwe") in {"CWE-798", "CWE-259"}:
        return ("secret", path)
    return ("weakness", path, str(finding.get("cwe") or finding.get("rule_id") or finding.get("title")))


def compare(before: dict, after: dict, fixed_ids: set[str]) -> dict[str, Any]:
    """`fixed_ids` are the findings that the pushed fixes were made for."""
    old, new = _findings(before), _findings(after)
    old_states, new_states = _stage_states(before), _stage_states(after)
    now = Counter(map(_key, new))
    by_key: dict[tuple, list[dict]] = defaultdict(list)
    for item in old:
        by_key[_key(item)].append(item)

    result: dict[str, Any] = {"fixed": [], "remaining": [], "not_checked": [], "new": []}
    for key, items in by_key.items():
        pushed = [x for x in items if str(x.get("id")) in fixed_ids]
        if not pushed:
            continue
        # Findings of the same kind that nobody fixed are still expected in the new report.
        still_there = now[key] > len(items) - len(pushed)
        for item in pushed:
            state = "remaining" if still_there else "fixed" if _was_checked(item, new_states) else "not_checked"
            result[state].append(str(item["id"]))

    extra = {key: count - len(by_key.get(key, [])) for key, count in now.items()}
    for item in new:
        key = _key(item)
        if extra[key] > 0 and str(item.get("severity")).lower() in SERIOUS and _was_checked(item, old_states):
            extra[key] -= 1
            result["new"].append({k: item.get(k) for k in ("title", "severity", "path", "line")})
    result["new_count"], result["new"] = len(result["new"]), result["new"][:20]
    result["status"] = "attention" if result["remaining"] or result["new_count"] else "incomplete" if result["not_checked"] else "confirmed"
    return result


def _link(ci: dict | None) -> str:
    url = str((ci or {}).get("job_url") or (ci or {}).get("pipeline_url") or "")
    return url if re.fullmatch(r"https://gitlab\.com/[\w./-]+", url) else ""


def record_scan(db: Any, scan: dict, trusted: bool = False) -> int:
    """Called for each uploaded report. Returns how many pushed branches it was compared with.

    `trusted` is the operator's own verification scan, which may report on any repository.
    """
    done = 0
    pushes = {p["push_id"]: p for p in db.fix_pushes.find({"project_id": scan["project_id"], "branch_name": scan["branch"]})}
    if trusted:
        pushes.update({p["push_id"]: p for p in db.fix_pushes.find({"repository_url": scan["repository_url"], "branch_name": scan["branch"]})})
    for push in pushes.values():
        source = db.scans.find_one({"scan_id": push["scan_id"]})
        if not source:
            continue
        same = str(scan.get("commit_sha") or "").lower() == str(push["commit_sha"]).lower()
        earlier = push.get("recheck") or {}
        if earlier.get("same_commit") and not same:
            continue  # the exact commit was already checked; later work on the branch says less about the fixes
        result = compare(source.get("report") or {}, scan.get("report") or {}, set(push["finding_ids"]))
        result.update(scan_id=scan["scan_id"], commit_sha=scan.get("commit_sha"), same_commit=same, job_url=_link(scan.get("ci")), checked_at=datetime.now(timezone.utc).isoformat())
        db.fix_pushes.update_one({"push_id": push["push_id"]}, {"$set": {"recheck": result}})
        done += 1
    return done
