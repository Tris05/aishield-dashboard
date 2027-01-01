"""Commit accepted fixes on a new branch.

Works on Git objects only. The repository is never checked out, so its hooks, filters, symlinks and
submodules are not used, and each file is exactly the scanned one plus the accepted edits.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from fastapi import HTTPException

from . import edits as ed
from .source import safe_relative_path

logger = logging.getLogger(__name__)

GIT_USERS = {"github.com": "x-access-token", "gitlab.com": "oauth2"}
GIT_SAFETY = ["-c", "http.followRedirects=false", "-c", "http.sslVerify=true", "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never"]
BOT = {"NAME": "AIShield Bot", "EMAIL": "aishield-bot@users.noreply.github.com"}


def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def run_git(args: list[str], cwd: Path, env: dict | None = None, data: bytes | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    """Run Git without a shell. Input and output stay bytes, so line endings are never converted."""
    return subprocess.run(["git", *args], cwd=cwd, env=env, input=data, capture_output=True, timeout=timeout, check=False)


def _git_error(result: subprocess.CompletedProcess, token: str = "") -> str:
    message = (result.stderr or result.stdout or b"Git returned no diagnostic message.").decode("utf-8", "replace").strip()
    message = re.sub(r"https://[^/@\s]+@", "https://[REDACTED]@", message)
    return (message.replace(token, "[REDACTED]") if token else message)[:1500]


# What Git and the hosts print, and what it means for the user. Their own text is only logged.
GIT_REASONS = (
    (r"protected branch|pre-receive hook declined|GH006|GH013", "The repository's branch rules do not allow this branch. Choose another branch name or change the rules."),
    (r"not allowed to (push|upload)|write access to repository not granted|permission to \S+ denied|error: 403", "The token may not do this. It needs read and write access to this repository, and its owner must be allowed to push."),
    (r"authentication failed|access denied|invalid (username|credentials)|could not read (username|password)|error: 401", "The Git host refused the token. Check that it is complete, has not expired, and has read and write access to this repository."),
    (r"repository .*not found|project you were looking for could not be found|error: 404", "The repository was not found with this token. Check that the token belongs to this project or to one of its members."),
    (r"could not resolve host|failed to connect|connection (was )?(reset|refused|timed out)|error: 5\d\d|error: 429", "The Git host could not be reached or is busy. Try again in a few minutes."),
)


def _git_reason(message: str, otherwise: str) -> str:
    return next((text for pattern, text in GIT_REASONS if re.search(pattern, message, re.I)), otherwise)


def clone_address(repository_url: str) -> str:
    """GitLab redirects addresses without .git, and redirects are refused so that the token only goes to the given address."""
    return repository_url.rstrip("/").removesuffix(".git") + ".git"


def sort_key(proposal: dict) -> tuple:
    """Fixes are always combined in this order, for the conflict check and for the push."""
    return (int(proposal.get("line") or 0), str(proposal.get("fix_id")))


def combined_text(source: str, proposals: list[dict]) -> str:
    """The real file with all given fixes applied. Raises EditError when they do not fit together."""
    text = ed.normalize_newlines(source)
    groups = []
    for proposal in sorted(proposals, key=sort_key):
        masked = ed.mask(text, proposal.get("mask_line"))
        groups.append([{k: masked.restore(e[k]) for k in ("search", "replace")} for e in proposal["edits"]])
    updated = ed.combine(text, groups)
    if updated == text:
        raise ed.EditError("The fixes leave the file unchanged.")
    path = str(proposals[0]["path"])
    ed.check_syntax(path, text, updated)
    return ed.restore_newlines(source, updated)


def _check_inputs(commit_sha: str, source_branch: str, branch_name: str, proposals: list[dict], token: str) -> None:
    if not proposals:
        raise HTTPException(400, "No accepted fixes were supplied.")
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit_sha):
        raise HTTPException(400, "A valid scanned commit SHA is required.")
    if not token.strip() or re.search(r"\s", token.strip()):
        raise HTTPException(400, "A valid Git repository access token is required.")
    name = branch_name.strip()
    if not name or len(name) > 200 or name.startswith(("-", "refs/")) or subprocess.run(
            ["git", "check-ref-format", "--branch", name], capture_output=True, check=False).returncode:
        raise HTTPException(400, "Invalid remediation branch name.")
    if name == source_branch:
        raise HTTPException(400, "Choose a new branch name. Fixes are never pushed to the scanned branch.")
    for proposal in proposals:
        if not proposal.get("edits") or not proposal.get("source_hash"):
            raise HTTPException(409, "A fix was generated by an older version of AIShield. Generate it again.")


def _askpass(folder: Path) -> Path:
    script = folder / "askpass.sh"
    script.write_bytes(b'#!/bin/sh\ncase "$1" in *Username*) printf "%s\\n" "$AISHIELD_GIT_USERNAME" ;; *) printf "%s\\n" "$AISHIELD_GIT_TOKEN" ;; esac\n')
    script.chmod(0o700)
    return script


def apply_and_push(repository_url: str, commit_sha: str, source_branch: str, branch_name: str, proposals: list[dict], token: str) -> dict:
    """All or nothing: every fix is applied and checked before one commit is pushed to a new branch."""
    token, branch_name = token.strip(), branch_name.strip()
    _check_inputs(commit_sha, source_branch, branch_name, proposals, token)
    username = GIT_USERS.get(urlparse(repository_url).hostname or "")
    if not username:
        raise HTTPException(400, "Only GitHub and GitLab repositories are supported.")
    by_path: dict[str, list[dict]] = {}
    for proposal in proposals:
        by_path.setdefault(safe_relative_path(proposal["path"]), []).append(proposal)

    temp = Path(tempfile.mkdtemp(prefix="aishield-remediate-"))
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({
        "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": str(_askpass(temp)), "AISHIELD_GIT_USERNAME": username, "AISHIELD_GIT_TOKEN": token,
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        **{f"GIT_{who}_{key}": value for who in ("AUTHOR", "COMMITTER") for key, value in BOT.items()},
    })

    def git(args: list[str], status: int, problem: str, data: bytes | None = None, timeout: int = 60, cwd: Path | None = None) -> bytes:
        result = run_git([*GIT_SAFETY, *args], cwd or repo, env, data, timeout)
        if result.returncode:
            error = _git_error(result, token)
            logger.error("Remediation Git step failed | step=%s | error=%s", args[0], error)
            if args[0] in {"clone", "ls-remote", "push"}:
                problem = _git_reason(error, problem)
            raise HTTPException(status, problem + " No branch was pushed.")
        return result.stdout

    repo = temp / "repo"
    try:
        git(["clone", "--quiet", "--no-checkout", "--no-tags", "--filter=blob:none", clone_address(repository_url), "repo"], 502,
            "Could not clone the repository. The backend log has the details.", timeout=180, cwd=temp)
        if git(["ls-remote", "--heads", "origin", f"refs/heads/{branch_name}"], 502, "Could not list the repository's branches.").strip():
            raise HTTPException(409, f"The branch {branch_name} already exists. Choose another name. No branch was pushed.")
        if run_git(["cat-file", "-e", f"{commit_sha}^{{commit}}"], repo, env).returncode:
            git(["fetch", "--quiet", "--filter=blob:none", "origin", commit_sha], 409,
                "The scanned commit is no longer available from the repository. Run a fresh scan.", timeout=120)
        commit = git(["rev-parse", "--verify", f"{commit_sha}^{{commit}}"], 409, "The scanned commit could not be read. Run a fresh scan.").decode().strip()
        git(["read-tree", commit], 500, "Could not read the scanned commit.")

        for path, group in sorted(by_path.items()):
            entry = git(["ls-tree", "-z", commit, "--", f":(literal){path}"], 500, f"Could not read {path}.").decode("utf-8", "replace")
            match = re.match(r"(100644|100755) blob ([0-9a-f]{40,64})\t", entry)
            if not match:
                raise HTTPException(422, f"{path} is not a regular file at the scanned commit. No branch was pushed.")
            mode, blob = match.groups()
            try:
                source = git(["cat-file", "blob", blob], 502, f"Could not read {path}.", timeout=120).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise HTTPException(422, f"{path} is not UTF-8 text. No branch was pushed.") from exc
            if any(p["source_hash"] != content_hash(source) for p in group):
                raise HTTPException(409, f"{path} differs from the version the fix was written for. Run a fresh scan. No branch was pushed.")
            try:
                updated = combined_text(source, group)
            except ed.EditError as exc:
                raise HTTPException(409, f"The accepted fixes for {path} do not fit together. Accept fewer of them, then push again. No branch was pushed.") from exc
            new_blob = git(["hash-object", "-w", "--stdin"], 500, f"Could not store {path}.", data=updated.encode("utf-8")).decode().strip()
            git(["update-index", "-z", "--index-info"], 500, f"Could not update {path}.", data=f"{mode} {new_blob}\t{path}\0".encode("utf-8"))

        tree = git(["write-tree"], 500, "Could not create the remediation commit.").decode().strip()
        changed = [x for x in git(["diff-tree", "-r", "-z", "--no-renames", "--name-only", commit, tree], 500, "Could not check the changed files.").decode("utf-8").split("\0") if x]
        if sorted(changed) != sorted(by_path):
            raise HTTPException(500, "The commit would change unexpected files. No branch was pushed.")

        finding_ids = sorted({str(x) for p in proposals for x in (p.get("finding_ids") or [p.get("finding_id")]) if x})
        message = "\n".join([
            "fix(security): apply AIShield-approved fixes", "",
            *(f"- {p['path']}:{p.get('line') or '?'} {' '.join(str(p.get('title') or 'security finding').split())[:120]}" for p in sorted(proposals, key=lambda x: (x["path"], sort_key(x)))), "",
            f"AIShield scan commit: {commit}", f"AIShield finding IDs: {', '.join(finding_ids)}", ""])
        head = git(["commit-tree", tree, "-p", commit, "-F", "-"], 500, "Could not create the remediation commit.", data=message.encode("utf-8")).decode().strip()
        # The empty lease makes the push fail if somebody created the branch in the meantime.
        git(["push", "--quiet", f"--force-with-lease=refs/heads/{branch_name}:", "origin", f"{head}:refs/heads/{branch_name}"], 502,
            "The Git host rejected the push. Check the token's write permission and the branch rules.", timeout=180)
        return {"branch_name": branch_name, "commit_sha": head, "changed_files": sorted(changed), "finding_ids": finding_ids}
    except subprocess.TimeoutExpired as exc:
        logger.error("Remediation Git step timed out")
        raise HTTPException(504, "A Git operation timed out. Check whether the branch exists before trying again.") from exc
    finally:
        env.pop("AISHIELD_GIT_TOKEN", None)
        shutil.rmtree(temp, onerror=_make_writable)


def _make_writable(remove, path, _error) -> None:
    """Git marks object files read-only, which stops Windows from deleting them."""
    try:
        os.chmod(path, 0o700)
        remove(path)
    except OSError:
        logger.warning("A temporary remediation file could not be removed")
