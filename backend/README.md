# AIShield Dashboard Backend

FastAPI service for scan ingestion, dashboard report retrieval, Gemini patch generation, patch review, and GitHub/GitLab branch pushes. The scanner itself remains in the separate `aishield-scanner` repository and continues to run on GitLab Runner.

## Local setup

```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env  # Windows: Copy-Item .env.example .env
# Edit .env, especially MONGODB_URI and AISHIELD_INGEST_TOKEN
uvicorn app.main:app --reload --port 8000
```

Health: `http://localhost:8000/api/v1/health`; readiness (checks MongoDB): `http://localhost:8000/api/v1/ready`. Never commit `.env`.

## Required settings

- `MONGODB_URI`: MongoDB Atlas connection string. Add the backend server's outbound IP to Atlas Network Access, or temporarily use `0.0.0.0/0` only for a student demo and replace it before real use. Create a database user with read/write access to the `aishield` database.
- `AISHIELD_INGEST_TOKEN`: long random string for the operator's own verification scan, set in the GitLab scanner project as `AISECURITY_UPLOAD_TOKEN`. Scanned projects do not need it.
- `AISHIELD_API_URL`, `GITLAB_UPLOAD_NAMESPACES`, `MAX_UPLOADS_PER_HOUR`: see [Connect scanner to the dashboard](../README.md#connect-scanner-to-the-dashboard).
- `PUBLIC_BASE_URL`: deployed Next.js frontend origin.
- `BACKEND_CORS_ORIGINS`: comma-separated frontend origins.
- `GEMINI_API_KEY`: set only if you want remediation enabled; never expose it to the browser.
- `GEMINI_MODEL`: defaults to `gemini-3.8-flash`. Google retired `gemini-2.5-flash`, so replace it if your deployment still sets it.
- `FIX_WORKERS` (3) and `MAX_FIXES_PER_SCAN` (150): fixes written at the same time, and the limit per report.

## API overview

- `POST /api/v1/scans/upload` — Bearer token signed by GitLab for the CI job (`services/gitlab_identity.py`), or the operator's ingest token; stores report and issues an unguessable dashboard URL.
- `GET /api/v1/public/scans/{access_token}` — public bearer-link access to a report.
- `POST /api/v1/public/scans/{access_token}/remediation/sessions` — explicit consent and session creation.
- `POST /api/v1/remediation/sessions/{session_id}/generate` — starts writing fixes in the background and returns at once. Optional body: `finding_ids` to add findings, and `git_token` to read a private repository (not stored).
- `GET /api/v1/remediation/sessions/{session_id}` — progress, proposals and decisions.
- `PATCH /api/v1/remediation/sessions/{session_id}/decisions` — accepted/rejected fix decisions.
- `POST /api/v1/remediation/sessions/{session_id}/apply` — requires PAT in request body, applies accepted fixes all-or-nothing, creates one commit and pushes one new branch. It never pushes to an existing branch. PAT is not stored.

## How a fix is made

1. `services/remediation.py` groups findings that share a file and line, and queues one fix for each group.
2. `services/edits.py` replaces likely secrets with placeholders. The values stay in memory: neither Gemini nor MongoDB receives them.
3. `services/gemini.py` sends the rules in `policies/`, the matching guide in `fix-specs/`, the finding and the source. Small files are sent whole; large ones as imports plus the surrounding function.
4. Gemini returns JSON with exact search and replace edits, an explanation and the risk. It never writes a diff.
5. The answer is refused when it was cut off, when an edit does not match the file exactly once, when the result is not valid code (Python, JavaScript, TypeScript, JSON), or when it adds a scanner suppression, a credential or an unsafe construct, or removes an access check. Gemini gets one chance to correct it.
6. The backend creates the diff that the reviewer sees, and reports fixes that change the same code.
7. The push applies the same edits to the scanned commit, and stops if the file is different.

These checks do not prove that a fix is correct. Review each change, run the project's tests and scan the new branch.

## Package updates

`services/packages.py` groups the findings of one package and chooses the lowest version in the report that fixes all advisories that have a fix. It changes the version in `requirements*.txt` and `constraints*.txt`. Entries with checksums, without a version, or with a limit that excludes the fixed version need a manual update. Reports from scanner versions after 0.2.0 name the fixed version more often.

## Checking a pushed fix

Every uploaded scan of a branch that AIShield pushed is compared with the original report (`services/verification.py`). Line numbers are ignored, because fixes move code. A finding counts as gone only when every scanner stage that reported it finished in the new scan; otherwise it is shown as not checked. The scan of the exact pushed commit takes priority over scans of later commits.

To add a guide for another weakness, follow `fix-specs/_schema.md`.

## Tests

```bash
python -m unittest discover -s tests
```

The tests need Git. They use no network, database or Gemini key.

## Automated verification scan

Configure `GITLAB_VERIFICATION_PROJECT_ID`, `GITLAB_VERIFICATION_REF`, `GITLAB_VERIFICATION_TRIGGER_TOKEN`, and `GITLAB_VERIFICATION_ENGINE_IMAGE` to a GitLab project containing the scanner repository's root `.gitlab-ci.yml`. Add `AISECURITY_DASHBOARD_URL` and `AISECURITY_UPLOAD_TOKEN` as masked CI variables in that scanner project. The backend triggers the `scan-requested-public-repository` job against the pushed remediation branch. Without these settings, the response says `not_configured`; the branch push still succeeds and the user can trigger a scan manually.
