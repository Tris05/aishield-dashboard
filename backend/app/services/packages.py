"""Vulnerable packages: one entry per package, and a version update that needs no AI.

A pinned version in a requirements file is changed directly. Lockfiles hold checksums that only the
package manager can write, so for those the dashboard shows the target version and the command.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import HTTPException
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from . import edits as ed
from .gemini import Proposal
from .source import safe_relative_path

CATEGORY = "dependency"
SEVERITIES = ("critical", "high", "medium", "low", "info")
NAME = re.compile(r"(?:@[\w.-]+/)?[\w./-]+")
REQUIREMENTS = re.compile(r"(?:^|/)(?:requirements|constraints)[\w.-]*\.txt$|(?:^|/)requirements/[\w.-]+\.txt$", re.I)
HINTS = {
    "package-lock.json": "Run npm audit fix. For a package from your own package.json that is still listed, run npm install <package>@<version>. Then test, and commit package.json and package-lock.json.",
    "yarn.lock": "Update each package with your Yarn version's upgrade command, test, and commit package.json and yarn.lock.",
    "pnpm-lock.yaml": "Run pnpm audit --fix, then pnpm install. Test, and commit package.json and pnpm-lock.yaml.",
    "poetry.lock": "Run poetry update <package> for each package, test, and commit poetry.lock.",
    "uv.lock": "Run uv lock --upgrade-package <package> for each package, test, and commit uv.lock.",
    "go.mod": "Run go get <package>@v<version> for each package, then go mod tidy. Test, and commit go.mod and go.sum.",
    "cargo.lock": "Run cargo update -p <package> for each package, test, and commit Cargo.lock.",
    "gemfile.lock": "Run bundle update <package> for each package, test, and commit Gemfile.lock.",
}
OTHER_HINT = "Update these packages with your package manager, test, and commit the changed files."


def is_package_finding(finding: dict) -> bool:
    return str(finding.get("category") or "").lower() == CATEGORY and bool(finding.get("path")) and bool(package_name(finding))


def package_name(finding: dict) -> str:
    name = str(finding.get("package") or "").strip()
    return name if NAME.fullmatch(name) and len(name) <= 200 else ""


def advisory(finding: dict) -> str:
    """The CVE when there is one, because older reports list the same issue again under its GHSA number."""
    text = " ".join(str(finding.get(k) or "") for k in ("vulnerability_id", "rule_id", "title", "evidence"))
    match = re.search(r"CVE-\d{4}-\d{3,}", text, re.I)
    return (match.group(0) if match else str(finding.get("vulnerability_id") or finding.get("rule_id") or finding.get("id"))).upper()


def _version(value: str) -> Version | None:
    try:
        return Version(value.strip().removeprefix("v"))
    except InvalidVersion:
        return None


def _fixed(finding: dict) -> set[Version]:
    # The evidence holds the whole list; the field of older reports only its first entry.
    listed = re.search(r"\bfixed=([^;]+)", str(finding.get("evidence") or ""))
    values = f"{finding.get('fixed_version') or ''},{listed.group(1) if listed else ''}".split(",")
    return {v for v in map(_version, values) if v}


def _is_fixed(version: Version, fixed: set[Version]) -> bool:
    """Whether a version contains the fix, given one fixed release per maintained major version."""
    later = [f for f in fixed if f > version]
    same_major = [f for f in fixed if f <= version and f.major == version.major]
    return not later or (bool(same_major) and all(f.major != version.major for f in later))


def choose_target(installed: Version, advisories: list[set[Version]]) -> Version | None:
    """The lowest listed version that fixes every advisory. None when that cannot be decided."""
    candidates = sorted({v for fixed in advisories for v in fixed if v > installed and (not v.is_prerelease or installed.is_prerelease)})
    return next((v for v in candidates if all(_is_fixed(v, fixed) for fixed in advisories)), None)


def groups(findings: list[dict]) -> dict[tuple[str, str], dict[str, Any]]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for item in findings:
        if not isinstance(item, dict) or not is_package_finding(item):
            continue
        path, name = str(item["path"]).replace("\\", "/"), package_name(item)
        group = found.setdefault((path, str(canonicalize_name(name)) if REQUIREMENTS.search(path) else name.lower()),
                                 {"path": path, "package": name, "findings": [], "advisories": {}, "installed": set()})
        group["findings"].append(item)
        group["advisories"].setdefault(advisory(item), set()).update(_fixed(item))
        installed = _version(str(item.get("installed_version") or ""))
        if installed:
            group["installed"].add(installed)
    for group in found.values():
        fixable = [x for x in group["advisories"].values() if x]
        group["unfixed"] = len(group["advisories"]) - len(fixable)
        group["target"] = choose_target(max(group["installed"]), fixable) if group["installed"] and fixable else None
        group["automatic"] = bool(group["target"] and REQUIREMENTS.search(group["path"]) and _allowed(group["path"]))
    return found


def _allowed(path: str) -> bool:
    try:
        return safe_relative_path(path) == path
    except HTTPException:
        return False


def reason(group: dict[str, Any]) -> str:
    """Why there is no automatic update; empty when there is one."""
    if group["automatic"]:
        return ""
    if not group["target"]:
        return "The report names no version that fixes this package. Check the advisory for an alternative."
    return f"Update {group['package']} to {group['target']} or later with your package manager. See Vulnerable packages."


def overview(findings: list[dict]) -> list[dict]:
    """Vulnerable packages per file, the most serious first."""
    files: dict[str, dict] = {}
    for group in groups(findings).values():
        worst = min((SEVERITIES.index(s) for x in group["findings"] if (s := str(x.get("severity") or "").lower()) in SEVERITIES), default=2)
        name = group["path"].rsplit("/", 1)[-1].lower()
        entry = files.setdefault(group["path"], {"path": group["path"], "hint": "" if REQUIREMENTS.search(group["path"]) else HINTS.get(name, OTHER_HINT), "packages": []})
        entry["packages"].append({
            "package": group["package"], "installed": ", ".join(map(str, sorted(group["installed"]))) or "unknown", "target": str(group["target"] or ""),
            "advisories": len(group["advisories"]), "without_fix": group["unfixed"], "severity": SEVERITIES[worst],
            "automatic": group["automatic"], "finding_ids": [str(x.get("id")) for x in group["findings"]]})
    for entry in files.values():
        entry["packages"].sort(key=lambda p: (SEVERITIES.index(p["severity"]), p["package"].lower()))
    return sorted(files.values(), key=lambda e: e["path"])


def _raise_version(line: str, target: Version) -> str:
    """The same requirement line with a higher version. Extras, markers, spacing and comments stay as they are."""
    if "--hash" in line or line.rstrip().endswith("\\"):
        raise ed.EditError("This requirement has checksums, which pip-compile or your package manager must create.")
    code = re.split(r"\s#", line, maxsplit=1)[0]
    try:
        requirement = Requirement(code.strip())
    except InvalidRequirement as exc:
        raise ed.EditError("This requirement line has a format that is not changed automatically.") from exc
    pins = [s for s in requirement.specifier if s.operator in {"==", ">="} and not s.version.endswith("*")]
    if len(pins) != 1:
        raise ed.EditError("This requirement has no single version that can be raised.")
    if any(not s.contains(target, prereleases=True) for s in requirement.specifier if s is not pins[0]):
        raise ed.EditError(f"Another limit on the same line excludes the fixed version {target}. Decide whether that limit can change.")
    updated, count = re.subn(rf"({re.escape(pins[0].operator)}\s*){re.escape(pins[0].version)}(?![\w.*+!-])", rf"\g<1>{target}", code, count=1)
    if count != 1 or not Requirement(updated.strip()).specifier.contains(target, prereleases=True):
        raise ed.EditError("The version could not be changed safely.")
    return updated + line[len(code):]


def update_package(findings: list[dict], source: str) -> tuple[Proposal, int | None]:
    """Propose the update for one package. Returns the proposal and the line it changes."""
    group = next(iter(groups(findings).values()))
    name, target = str(canonicalize_name(group["package"])), group["target"]
    result = Proposal("manual", "", spec="package-update")
    text = ed.normalize_newlines(source)
    masked = ed.mask(text)
    lines = masked.text.split("\n")
    matches = [i for i, x in enumerate(lines) if (m := re.match(r"\s*([A-Za-z0-9][\w.-]*)", x)) and canonicalize_name(m.group(1)) == name]
    if not matches:
        result.message = f"{group['package']} is not listed in {group['path']}. Another package installs it, so update that one, or add {group['package']}=={target}."
        return result, None
    try:
        # Whole lines with their neighbours, as many as are needed to make the text unique.
        changes = []
        for index in matches:
            new = _raise_version(lines[index], target)
            before, after = index, index + 1
            while masked.text.count("\n".join(lines[before:after])) > 1 and (before > 0 or after < len(lines)):
                before, after = max(0, before - 1), min(len(lines), after + 1)
            changes.append({"search": "\n".join(lines[before:after]), "replace": "\n".join([*lines[before:index], new, *lines[index + 1:after]])})
        updated = ed.apply_edits(masked.text, changes)
        if ed.apply_edits(text, [{k: masked.restore(v) for k, v in c.items()} for c in changes]) != masked.restore(updated):
            raise ed.EditError("The update does not apply cleanly to the original file.")
    except ed.EditError as exc:
        result.message = str(exc)
        return result, matches[0] + 1
    old = max(group["installed"])
    fixed = [a for a, versions in group["advisories"].items() if versions]
    result.status, result.edits, result.patch = "proposed", changes, ed.display_diff(group["path"], masked.text, updated)
    result.message = "The version was changed without AI. The change applies to the scanned commit."
    result.explanation = f"Updates {group['package']} from {old} to {target}, the lowest listed version that fixes {', '.join(sorted(fixed)[:8])}{f' and {len(fixed) - 8} more' if len(fixed) > 8 else ''}."
    result.risk = (f"This is a new major version ({old.major} to {target.major}). Read its release notes, because functions that you use may have changed." if target.major != old.major
                   else "Install the new version and run your tests. Another package may limit which versions are possible.")
    if group["unfixed"]:
        result.notes.append(f"{group['unfixed']} other {'advisory' if group['unfixed'] == 1 else 'advisories'} for this package {'has' if group['unfixed'] == 1 else 'have'} no fixed version in the report.")
    return result, matches[0] + 1
