from __future__ import annotations
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
import json, logging, re, secrets
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import ConfigurationError, ServerSelectionTimeoutError
from .config import settings
from .database import get_database, ensure_indexes, close_database
from .schemas import ScanUpload, ConsentRequest, DecisionsRequest, ApplyRequest, GenerateRequest
from .security import require_uploader, require_viewer_token, validate_public_repo_url, sha256, new_token
from .services import packages, remediation, verification
from .services.gitlab_identity import Identity
from .services.patching import apply_and_push
from .services.gitlab_trigger import trigger_verification

app=FastAPI(title="AIShield Dashboard API",version="0.1.0",description="Report ingestion and consent-based AI remediation for public repositories.")
app.add_middleware(CORSMiddleware,allow_origins=list(settings.cors_origins),allow_credentials=False,allow_methods=["GET","POST","PATCH","OPTIONS"],allow_headers=["Authorization","Content-Type","X-AIShield-Viewer-Token"])

# Both errors mean that no database server was reached, so nothing was stored and the scanner may safely try again.
@app.exception_handler(ConfigurationError)
@app.exception_handler(ServerSelectionTimeoutError)
def database_unreachable(_request, exc: Exception) -> JSONResponse:
    logging.getLogger(__name__).error("The database cannot be reached: %s", exc)
    return JSONResponse({"detail":"The dashboard cannot reach its database. Its owner should check that the MongoDB cluster is running and that MONGODB_URI is right."},status_code=503)

@app.on_event("shutdown")
def shutdown() -> None: close_database()

@app.get("/api/v1/health")
def health() -> dict: return {"status":"ok","service":"aishield-dashboard-api"}

@app.get("/api/v1/ready")
def ready() -> dict:
    try: get_database().command("ping"); return {"status":"ready","database":"connected"}
    except Exception as exc: raise HTTPException(503,f"Database unavailable ({type(exc).__name__}).") from exc

@app.post("/api/v1/scans/upload")
def upload_scan(payload: ScanUpload, uploader: Identity | None = Depends(require_uploader)) -> dict:
    db=get_database()
    ensure_indexes(db)
    canonical,provider,repo_key=validate_public_repo_url(payload.repository_url)
    if uploader and canonical.lower()!=uploader.repository_url.lower():
        # A project may scan another repository, but must not be able to add reports to that repository's own history.
        repo_key=sha256(f"{canonical.lower()}|scanned-by:{uploader.project_id}")
    if not isinstance(payload.report.get("findings"), list):
        raise HTTPException(422, "report.findings must be a JSON array.")
    encoded=json.dumps(payload.report,ensure_ascii=False,separators=(",",":" )).encode("utf-8")
    if len(encoded)>settings.max_report_bytes: raise HTTPException(413,f"Report exceeds MAX_REPORT_BYTES ({settings.max_report_bytes}).")
    now=datetime.now(timezone.utc)
    if uploader and db.scans.count_documents({"uploader_project_id":uploader.project_id,"created_at":{"$gte":now-timedelta(hours=1)}})>=settings.max_uploads_per_hour:
        raise HTTPException(403,f"This project already uploaded {settings.max_uploads_per_hour} reports in the last hour. Try again later.")
    project=db.projects.find_one({"repo_key":repo_key})
    if not project:
        project_id="proj_"+repo_key[:16]
        db.projects.insert_one({"project_id":project_id,"repo_key":repo_key,"repository_url":canonical,"provider":provider,"created_at":now,"latest_scan_id":None})
    else: project_id=project["project_id"]
    scan_id="scan_"+secrets.token_hex(12); viewer_token=new_token(); status=payload.scan_status.lower()
    if status not in {"completed","incomplete","failed","error"}: status="completed"
    scan={"scan_id":scan_id,"project_id":project_id,"repository_url":canonical,"provider":provider,"branch":payload.branch,"commit_sha":payload.commit_sha,"scan_status":status,"scanner_version":payload.scanner_version,"ci":payload.ci,"uploader_project_id":uploader.project_id if uploader else None,"report":payload.report,"access_token_hash":sha256(viewer_token),"created_at":now,"updated_at":now}
    db.scans.insert_one(scan)
    # Keep the most recently uploaded scan as the current report; all previous scan documents remain stored.
    db.projects.update_one({"project_id":project_id},{"$set":{"latest_scan_id":scan_id,"updated_at":now}})
    try: compared=verification.record_scan(db,scan,trusted=uploader is None)
    except Exception:  # the report is stored, so a failed comparison must not fail the pipeline
        logging.getLogger(__name__).exception("A scan could not be compared with the pushed fixes"); compared=0
    return {"project_id":project_id,"scan_id":scan_id,"scan_status":status,"compared_fix_branches":compared,"dashboard_url":f"{settings.public_base_url}/s/{viewer_token}","message":"Report stored. Share the dashboard URL only with intended viewers."}

def _get_scan_by_token(db, token: str) -> dict:
    scan=db.scans.find_one({"access_token_hash":sha256(token)})
    if not scan: raise HTTPException(404,"Dashboard report not found or access URL is invalid.")
    return scan

@app.get("/api/v1/public/scans/{access_token}")
def public_scan(access_token: str) -> dict:
    scan=_get_scan_by_token(get_database(),access_token)
    return {"project_id":scan["project_id"],"scan_id":scan["scan_id"],"repository_url":scan["repository_url"],"provider":scan["provider"],"branch":scan["branch"],"commit_sha":scan.get("commit_sha"),"scan_status":scan["scan_status"],"created_at":scan["created_at"].isoformat(),"report":scan["report"],"not_fixable":remediation.not_fixable(scan),"packages":packages.overview(list(remediation.findings_by_id(scan).values()))}

@app.post("/api/v1/public/scans/{access_token}/remediation/sessions")
def create_remediation_session(access_token: str, body: ConsentRequest) -> dict:
    if not body.consent: raise HTTPException(403,"AI remediation requires explicit consent.")
    db=get_database(); scan=_get_scan_by_token(db,access_token)
    by_id=remediation.findings_by_id(scan)
    ids=body.finding_ids or remediation.fixable_ids(scan)
    if not ids or any(fid not in by_id for fid in ids): raise HTTPException(400,"Select valid finding IDs from this scan.")
    session_id="rem_"+secrets.token_hex(12); now=datetime.now(timezone.utc)
    db.remediation_sessions.insert_one({"session_id":session_id,"scan_id":scan["scan_id"],"project_id":scan["project_id"],"access_token_hash":sha256(access_token),"status":"consented","consent":True,"finding_ids":ids,"decisions":{},"created_at":now,"updated_at":now})
    return {"session_id":session_id,"status":"consented","finding_count":len(ids),"message":"Consent recorded for this remediation session. Source context will be retrieved only for selected findings."}

def _session(db, session_id: str, viewer_token: str) -> tuple[dict,dict]:
    session=db.remediation_sessions.find_one({"session_id":session_id,"access_token_hash":sha256(viewer_token)})
    if not session: raise HTTPException(404,"Remediation session not found.")
    scan=db.scans.find_one({"scan_id":session["scan_id"]})
    if not scan: raise HTTPException(404,"Source scan no longer exists.")
    return session,scan

def _session_view(db, session: dict) -> dict:
    proposals=remediation.current_proposals(db,session)
    pending=sum(p["status"] in remediation.PENDING for p in proposals)
    return {"session_id":session["session_id"],"status":"generating" if pending else session.get("status"),"pending":pending,"proposals":[remediation.public(p) for p in proposals],"pushes":[{k:x.get(k) for k in ("push_id","branch_name","commit_sha","changed_files","compare_url","fix_ids","verification","recheck","pushed_at")} for x in sorted(db.fix_pushes.find({"session_id":session["session_id"]}),key=lambda x:x["pushed_at"])]}

@app.get("/api/v1/remediation/sessions/{session_id}")
def get_session(session_id: str, viewer_token: str=Depends(require_viewer_token)) -> dict:
    db=get_database(); session,_=_session(db,session_id,viewer_token)
    return _session_view(db,session)

@app.post("/api/v1/remediation/sessions/{session_id}/generate",status_code=202)
def generate_fixes(session_id: str, body: GenerateRequest | None=None, viewer_token: str=Depends(require_viewer_token)) -> dict:
    """Start generation in the background. The dashboard then reads the session until nothing is pending."""
    db=get_database(); session,scan=_session(db,session_id,viewer_token)
    if not session.get("consent"): raise HTTPException(403,"Consent is required.")
    known=remediation.findings_by_id(scan)
    if not settings.gemini_api_key and not any(packages.is_package_finding(known[x]) for x in (body and body.finding_ids or session["finding_ids"]) if x in known): raise HTTPException(503,"AI fixes are not set up on this dashboard. Add GEMINI_API_KEY to the backend.")
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", str(scan.get("commit_sha") or "")):
        raise HTTPException(409,"This scan does not contain a valid commit SHA. Run a fresh scan with commit metadata before remediation.")
    body=body or GenerateRequest()
    queued=remediation.start(db,session,scan,body.finding_ids or session["finding_ids"],(body.git_token or "").strip())
    session,_=_session(db,session_id,viewer_token)
    return {**_session_view(db,session),"queued":queued}

@app.patch("/api/v1/remediation/sessions/{session_id}/decisions")
def save_decisions(session_id: str, body: DecisionsRequest, viewer_token: str=Depends(require_viewer_token)) -> dict:
    db=get_database(); session,_=_session(db,session_id,viewer_token)
    remediation.decide(db,session,body.decisions)
    return {"status":"saved","decisions":body.decisions}

@app.post("/api/v1/remediation/sessions/{session_id}/apply")
def apply_fixes(session_id: str, body: ApplyRequest, viewer_token: str=Depends(require_viewer_token)) -> dict:
    db=get_database(); session,scan=_session(db,session_id,viewer_token)
    proposals=list(db.fix_proposals.find({"session_id":session_id,"status":"proposed","decision":"accepted"}))
    if not proposals: raise HTTPException(400,"No fixes have been accepted.")
    if body.fix_ids is not None and set(body.fix_ids)!={p["fix_id"] for p in proposals}:
        raise HTTPException(409,"The accepted fixes changed since the page was loaded. Reload the page and check them. No branch was pushed.")
    if not body.git_token.strip():
        raise HTTPException(400,"A repository write token is required.")
    if not scan.get("commit_sha"):
        raise HTTPException(409,"The scan has no commit SHA; run a fresh scan before applying fixes.")
    result=apply_and_push(scan["repository_url"],str(scan["commit_sha"]),str(scan.get("branch") or ""),body.branch_name.strip(),proposals,body.git_token)
    try:
        triggered=trigger_verification(scan["repository_url"],result["branch_name"])
    except Exception as exc:
        triggered={"status":"trigger_failed","message":f"Branch was pushed, but verification trigger failed ({type(exc).__name__})."}
    p=scan["repository_url"].rstrip("/"); base,head=quote(str(scan.get("branch") or "main"),safe="/"),quote(result["branch_name"],safe="/")
    compare_url=f"{p}/compare/{base}...{head}" if scan["provider"]=="github" else f"{p}/-/compare/{base}...{head}"
    answer={"status":"pushed","branch_name":result["branch_name"],"commit_sha":result["commit_sha"],"changed_files":result["changed_files"],"compare_url":compare_url,"verification":triggered,"message":"Fixes pushed in one commit. Review the branch, run your tests, then create a Pull Request / Merge Request."}
    for item in proposals: db.fix_proposals.update_one({"fix_id":item["fix_id"]},{"$set":{"status":"pushed"}})
    db.fix_pushes.insert_one({"push_id":"push_"+secrets.token_hex(10),"project_id":scan["project_id"],"repository_url":scan["repository_url"],"scan_id":scan["scan_id"],"session_id":session_id,"branch_name":result["branch_name"],"commit_sha":result["commit_sha"],"changed_files":result["changed_files"],"compare_url":compare_url,"finding_ids":result["finding_ids"],"fix_ids":[x["fix_id"] for x in proposals],"verification":triggered,"recheck":None,"pushed_at":datetime.now(timezone.utc).isoformat()})
    db.remediation_sessions.update_one({"session_id":session_id},{"$set":{"status":"pushed","updated_at":datetime.now(timezone.utc)}})
    return answer
