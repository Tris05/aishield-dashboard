"""Remediation sessions: which findings can be fixed, background generation, decisions and conflicts."""
from __future__ import annotations

import hashlib
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from itertools import combinations
from typing import Any

from fastapi import HTTPException

from ..config import settings
from . import packages
from .edits import EditError
from .gemini import generate_fix
from .patching import combined_text, content_hash
from .source import fetch_source, safe_relative_path

logger = logging.getLogger(__name__)

FIXABLE_CATEGORIES = {"sast", "ai-code-security", "llm-application-security", "llm-runtime-security", "secure-coding",
                      "agent-tool-security", "secrets", "secret-exposure"}
SECRET_CATEGORIES = {"secrets", "secret-exposure"}
CODE_SUFFIXES = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go", ".rb", ".php", ".java", ".kt", ".cs", ".rs", ".swift", ".scala")
SEVERITIES = ("critical", "high", "medium")
PENDING = ("queued", "working")
STALE_AFTER = timedelta(minutes=10)
PUBLIC_FIELDS = ("fix_id", "title", "finding_id", "finding_ids", "path", "line", "status", "decision", "patch", "explanation", "risk", "notes", "conflicts_with", "validation_message")

_pool = ThreadPoolExecutor(max_workers=settings.fix_workers, thread_name_prefix="aishield-fix")
_lock = threading.Lock()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _norm(value: Any) -> str:
    return str(value or "").strip().lower().replace("_", "-").replace(" ", "-")


def why_not_fixable(finding: dict) -> str:
    """Empty when a fix can be generated. The dashboard shows this text, so both sides always agree."""
    category = _norm(finding.get("category"))
    if category not in FIXABLE_CATEGORIES:
        return "This type of finding is not fixed by changing one source file. Follow the recommended action."
    if _norm(finding.get("severity")) not in SEVERITIES:
        return "Automatic fixes cover critical, high and medium findings."
    line = finding.get("line")
    if not finding.get("path") or not isinstance(line, int) or line < 1:
        return "The scanner did not report a source file and line."
    try:
        path = safe_relative_path(str(finding["path"]))
    except HTTPException as exc:
        return str(exc.detail)
    if category in SECRET_CATEGORIES and not path.lower().endswith(CODE_SUFFIXES):
        return "Secrets in this type of file need a manual change. Replace the credential at its provider first."
    return ""


def findings_by_id(scan: dict) -> dict[str, dict]:
    items = scan.get("report", {}).get("findings", [])
    return {str(x["id"]): x for x in items if isinstance(x, dict) and x.get("id")}


def not_fixable(scan: dict) -> dict[str, str]:
    """Finding ID and reason, for every finding without an automatic fix."""
    findings = findings_by_id(scan)
    reasons = {fid: why_not_fixable(x) for fid, x in findings.items() if not packages.is_package_finding(x)}
    for group in packages.groups(list(findings.values())).values():
        reasons.update({str(x["id"]): packages.reason(group) for x in group["findings"]})
    return {fid: reason for fid, reason in reasons.items() if reason}


def _rank(finding: dict) -> int:
    return packages.SEVERITIES.index(s) if (s := _norm(finding.get("severity"))) in packages.SEVERITIES else 9


def fixable_ids(scan: dict) -> list[str]:
    findings, reasons = findings_by_id(scan), not_fixable(scan)
    return sorted((fid for fid in findings if fid not in reasons), key=lambda fid: _rank(findings[fid]))


def _place(finding: dict) -> tuple[str, str]:
    """Findings at the same place share one fix: the same line, or the same package in one file."""
    path = safe_relative_path(str(finding["path"]))
    if packages.is_package_finding(finding):
        return path, f"package:{packages.canonicalize_name(packages.package_name(finding))}"
    return path, f"line:{finding['line']}"


def public(proposal: dict) -> dict:
    return {k: proposal.get(k) for k in PUBLIC_FIELDS if k in proposal}


def _aware(value: datetime | None) -> datetime:
    return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)) if value else _now()


def current_proposals(db: Any, session: dict) -> list[dict]:
    """The latest proposal per location. Work that a backend restart interrupted is reported as failed."""
    found = [p for p in db.fix_proposals.find({"session_id": session["session_id"]}) if p.get("status") != "superseded"]
    if any(p["status"] in PENDING for p in found) and _now() - _aware(session.get("updated_at")) > STALE_AFTER:
        for p in found:
            if p["status"] in PENDING:
                p.update(status="failed", validation_message="Generation was interrupted. Try again.")
                db.fix_proposals.update_one({"fix_id": p["fix_id"]}, {"$set": {"status": "failed", "validation_message": p["validation_message"]}})
    return sorted(found, key=lambda p: (str(p.get("path")), int(p.get("line") or 0)))


def start(db: Any, session: dict, scan: dict, finding_ids: list[str], token: str = "") -> int:
    """Queue one proposal per file and line. Findings that already have one are skipped. Returns the number queued."""
    findings = findings_by_id(scan)
    groups: dict[tuple[str, str], list[dict]] = {}
    reasons = not_fixable(scan)
    for fid in dict.fromkeys(finding_ids):
        if fid not in findings:
            raise HTTPException(400, "Select valid finding IDs from this scan.")
        reason = reasons.get(fid, "")
        if reason and len(finding_ids) == 1:
            raise HTTPException(422, reason)
        if not reason:
            groups.setdefault(_place(findings[fid]), []).append(findings[fid])
    if not groups:
        raise HTTPException(422, "None of the selected findings can be fixed automatically.")
    # One fix covers the whole place, including findings the user did not select.
    for fid in fixable_ids(scan):
        item = findings[fid]
        group = groups.get(_place(item))
        if group is not None and all(x["id"] != item["id"] for x in group):
            group.append(item)

    existing: dict[tuple[str, str], list[dict]] = {}
    for p in db.fix_proposals.find({"session_id": session["session_id"]}):
        existing.setdefault((str(p.get("path")), str(p.get("place"))), []).append(p)
    used = len(list(db.fix_proposals.find({"scan_id": scan["scan_id"]})))
    created = []
    for (path, place), group in groups.items():
        earlier = existing.get((path, place), [])
        if any(p["status"] in (*PENDING, "proposed", "pushed") for p in earlier):
            continue
        if used + len(created) >= settings.max_fixes_per_scan:
            break
        # A flaw seen in the code guides the fix better than the symptom that a live test showed at the same place.
        group.sort(key=lambda x: (_norm(x.get("category")) == "llm-runtime-security", _rank(x)))
        # The same click sent twice gives the same ID, and the unique index then refuses the copy.
        fix_id = "fix_" + hashlib.sha256(f"{session['session_id']}|{path}|{place}|{len(earlier)}".encode()).hexdigest()[:20]
        proposal = {"fix_id": fix_id, "session_id": session["session_id"], "scan_id": scan["scan_id"], "finding_id": str(group[0]["id"]),
                    "finding_ids": [str(x["id"]) for x in group], "title": _title(group), "path": path, "place": place, "line": group[0].get("line"),
                    "status": "queued", "decision": "pending", "patch": "", "conflicts_with": [], "validation_message": "Waiting to be generated.", "created_at": _now()}
        try:
            db.fix_proposals.insert_one(proposal)
        except Exception as exc:
            if type(exc).__name__ == "DuplicateKeyError":
                continue
            raise
        for p in earlier:
            db.fix_proposals.update_one({"fix_id": p["fix_id"]}, {"$set": {"status": "superseded"}})
        created.append((proposal, group))
    if not created and used >= settings.max_fixes_per_scan:
        raise HTTPException(429, f"This report reached its limit of {settings.max_fixes_per_scan} generated fixes. Run a new scan to continue.")
    _touch(db, session["session_id"], "generating" if created else None)
    sources = _Sources(scan, token)
    for proposal, group in created:
        _pool.submit(_generate, db, proposal, group, sources)
    return len(created)


def _title(group: list[dict]) -> str:
    if packages.is_package_finding(group[0]):
        return f"Vulnerable package: {packages.package_name(group[0])}"
    return str(group[0].get("title") or "")[:200]


def _touch(db: Any, session_id: str, status: str | None = None) -> None:
    db.remediation_sessions.update_one({"session_id": session_id}, {"$set": {"updated_at": _now(), **({"status": status} if status else {})}})


class _Sources:
    """Files of one request. The token lives only here, in memory, until the last fix is done."""

    def __init__(self, scan: dict, token: str) -> None:
        self._args = (scan["repository_url"], str(scan["commit_sha"]))
        self._token, self._files, self._lock = token, {}, threading.Lock()
        self._refused: dict[str, HTTPException] = {}

    def get(self, path: str) -> str:
        with self._lock:
            # A refused file is not asked for again, and a host that limits requests ("") is left alone for the whole request.
            refused = self._refused.get(path) or self._refused.get("")
            if path not in self._files and refused:
                raise HTTPException(refused.status_code, refused.detail)
            if path not in self._files:
                try:
                    self._files[path] = fetch_source(*self._args, path, self._token)
                except HTTPException as exc:
                    self._refused["" if exc.status_code == 429 else path] = exc
                    raise
            return self._files[path]


def _progress(db: Any, proposal: dict, message: str) -> None:
    """Tell the page why a fix takes longer. This also shows that the work is still going on."""
    try:
        db.fix_proposals.update_one({"fix_id": proposal["fix_id"]}, {"$set": {"validation_message": message}})
        _touch(db, proposal["session_id"])
    except Exception:  # a missing note must not stop the fix
        logger.exception("The progress of a fix could not be stored")


def _generate(db: Any, proposal: dict, findings: list[dict], sources: _Sources) -> None:
    update: dict[str, Any] = {}
    source = ""
    try:
        db.fix_proposals.update_one({"fix_id": proposal["fix_id"]}, {"$set": {"status": "working", "validation_message": ""}})
        _touch(db, proposal["session_id"])
        source = sources.get(proposal["path"])
        line = proposal["line"]
        if packages.is_package_finding(findings[0]):
            result, line = packages.update_package(findings, source)
        else:
            result = generate_fix(findings, source, lambda message: _progress(db, proposal, message))
        update = {"status": result.status, "validation_message": result.message, "explanation": result.explanation, "risk": result.risk, "patch": result.patch,
                  "edits": result.edits, "notes": result.notes, "fix_spec": result.spec, "mask_line": result.mask_line, "attempts": result.attempts,
                  "model": settings.gemini_model if result.attempts else "", "line": line, "source_hash": content_hash(source)}
    except HTTPException as exc:
        update = {"status": "failed", "validation_message": str(exc.detail)}
    except Exception as exc:  # a worker must always leave a final status behind
        logger.exception("Fix generation crashed")
        update = {"status": "failed", "validation_message": f"Generation failed ({type(exc).__name__}). Try again."}
    try:
        with _lock:
            db.fix_proposals.update_one({"fix_id": proposal["fix_id"]}, {"$set": update})
            if update["status"] == "proposed":
                _mark_conflicts(db, proposal, source)
            waiting = any(p["status"] in PENDING for p in db.fix_proposals.find({"session_id": proposal["session_id"]}))
            _touch(db, proposal["session_id"], "generating" if waiting else "proposals_generated")
    except Exception:
        logger.exception("The result of a generated fix could not be stored")


def _mark_conflicts(db: Any, proposal: dict, source: str) -> None:
    """Try the new fix together with every other fix for the same file, while the source is at hand."""
    same = [p for p in db.fix_proposals.find({"session_id": proposal["session_id"], "path": proposal["path"]}) if p["status"] == "proposed"]
    for a, b in combinations(same, 2):
        if proposal["fix_id"] not in (a["fix_id"], b["fix_id"]):
            continue
        try:
            combined_text(source, [a, b])
        except EditError:
            for one, other in ((a, b), (b, a)):
                one["conflicts_with"] = sorted({*one.get("conflicts_with", []), other["fix_id"]})
                db.fix_proposals.update_one({"fix_id": one["fix_id"]}, {"$set": {"conflicts_with": one["conflicts_with"]}})


def decide(db: Any, session: dict, decisions: dict[str, str]) -> None:
    proposals = {p["fix_id"]: p for p in db.fix_proposals.find({"session_id": session["session_id"], "status": "proposed"})}
    if any(fid not in proposals or value not in {"accepted", "rejected", "pending"} for fid, value in decisions.items()):
        raise HTTPException(400, "Decision contains an unknown fix or invalid value.")
    final = {fid: decisions.get(fid, p.get("decision")) for fid, p in proposals.items()}
    for fid, value in final.items():
        clash = next((x for x in proposals[fid].get("conflicts_with", []) if value == "accepted" and final.get(x) == "accepted"), None)
        if clash:
            a, b = proposals[fid], proposals[clash]
            raise HTTPException(409, f"The fixes for {a['path']} lines {a.get('line')} and {b.get('line')} change the same code. Accept only one of them.")
    for fid, value in decisions.items():
        db.fix_proposals.update_one({"fix_id": fid, "session_id": session["session_id"]}, {"$set": {"decision": value}})
    db.remediation_sessions.update_one({"session_id": session["session_id"]}, {"$set": {"decisions": final, "updated_at": _now()}})
