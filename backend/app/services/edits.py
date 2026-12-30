"""Masking, applying and checking AI-written edits.

The model never writes a diff. It returns exact search/replace pairs, and this module turns them into
the new file. Everything here is plain text work: no network, no database, no repository code is run.
"""
from __future__ import annotations

import ast
import difflib
import json
import re
from dataclasses import dataclass, field

MAX_EDITS = 12
MAX_CHANGED_LINES = 120
MAX_CONTEXT_LINES = 400
MAX_CONTEXT_CHARS = 40_000


class EditError(ValueError):
    """The edits cannot be used. The message is shown to the user and sent back to the model once."""


# ---------------------------------------------------------------- masking

PLACEHOLDER = re.compile(r"__AISHIELD_SECRET_\d+__")
_SECRET_VALUES = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|gl[a-z]{2,8}-[A-Za-z0-9_.-]{16,})"),
    re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}|\bxapp-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\b(?:sk|rk|pk|whsec|hf|r8|gsk|xai|pplx|npm|pypi|dop_v1)[-_][A-Za-z0-9_-]{16,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?<=://)[^/\s:@'\"{}]*:[^@\s'\"{}]+(?=@)"),
    # A quoted value given to a name that sounds like a credential: API_KEY = "...", "token": '...'
    re.compile(r"(?i)[\w.-]*(?:key|token|secret|passw(?:or)?d|passwd|pwd|credential|auth)[\w-]*[\"']?\]?\s*(?::\s*[\w\[\]| ]+)?(?:=>|:=|[:=])\s*"
               r"[rbuf]{0,2}(?P<q>[\"'`])(?P<v>(?:(?!(?P=q))[^\\\n]|\\.){4,})(?P=q)"),
    # password=... inside a connection string or a properties file
    re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api_?key)=(?P<v>[A-Za-z0-9!@#$%^*_+./~-]{6,})(?=[;&\s\"']|$)"),
)
_LONG_LITERAL = re.compile(r"[\"'`](?P<v>[A-Za-z0-9+/=_-]{32,})[\"'`]")
_ANY_LITERAL = re.compile(r"(?P<q>[\"'`])(?P<v>(?:(?!(?P=q))[^\\\n]|\\.){4,})(?P=q)")


def _secret_spans(text: str, secret_line: int | None) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for pattern in _SECRET_VALUES:
        for match in pattern.finditer(text):
            spans.append(match.span("v") if "v" in pattern.groupindex else match.span())
    for match in _LONG_LITERAL.finditer(text):
        value = match.group("v")
        if re.search(r"\d", value) and re.search(r"[A-Za-z]", value):
            spans.append(match.span("v"))
    if secret_line:
        offset = 0
        for number, line in enumerate(text.splitlines(keepends=True), 1):
            if number == secret_line:
                spans += [(offset + m.start("v"), offset + m.end("v")) for m in _ANY_LITERAL.finditer(line)]
                break
            offset += len(line)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(s for s in spans if s[1] > s[0]):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    # One placeholder per line keeps every line number the same as in the real file.
    result = []
    for start, end in merged:
        for part in re.finditer(r"[^\r\n]+", text[start:end]):
            result.append((start + part.start(), start + part.end()))
    return result


@dataclass
class Masked:
    """Source with every likely secret replaced by a numbered placeholder. The values stay in memory only."""
    text: str
    values: dict[str, str] = field(default_factory=dict)

    def restore(self, text: str) -> str:
        return PLACEHOLDER.sub(lambda m: self.values.get(m.group(0), m.group(0)), text)

    def hide(self, text: str) -> str:
        for name, value in sorted(self.values.items(), key=lambda x: -len(x[1])):
            text = text.replace(value, name)
        return text


def mask(text: str, secret_line: int | None = None) -> Masked:
    """Deterministic, so the same placeholders can be rebuilt later from the same commit."""
    names: dict[str, str] = {}
    out, last = [], 0
    for start, end in _secret_spans(text, secret_line):
        value = text[start:end]
        if PLACEHOLDER.fullmatch(value):
            continue
        name = names.setdefault(value, f"__AISHIELD_SECRET_{len(names) + 1}__")
        out += [text[last:start], name]
        last = end
    return Masked("".join(out) + text[last:], {name: value for value, name in names.items()})


# ---------------------------------------------------------------- line endings

def normalize_newlines(text: str) -> str:
    """The form that is shown to the model and edited: plain newlines, no byte order mark."""
    return text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")


def restore_newlines(original: str, updated: str) -> str:
    """Give an edited file its original line endings back, also when the file mixes both kinds."""
    if original.startswith("\ufeff"):
        return "\ufeff" + restore_newlines(original[1:], updated)
    if "\r" not in original:
        return updated
    old = re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+$", original)
    endings = [re.search(r"(?:\r\n|\r|\n)?$", line).group(0) for line in old]
    usual = max(("\r\n", "\n", "\r"), key=endings.count)
    plain = [line.rstrip("\r\n") for line in old]
    new = updated.split("\n")
    trailing = new[-1] == ""
    if trailing:
        new.pop()
    out: list[str] = []
    for tag, i1, _i2, j1, j2 in difflib.SequenceMatcher(None, plain, new, autojunk=False).get_opcodes():
        for offset, line in enumerate(new[j1:j2]):
            out.append(line + ((endings[i1 + offset] or usual) if tag == "equal" else usual))
    text = "".join(out)
    return text if trailing or not out else re.sub(r"(?:\r\n|\r|\n)$", "", text)


# ---------------------------------------------------------------- context for the model

def _enclosing_block(text: str, line: int, end_line: int) -> tuple[int, int] | None:
    """Lines of the innermost Python function, or class body method, around the finding."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
            if start <= line and (node.end_lineno or start) >= end_line and (best is None or start > best[0]):
                best = (start, node.end_lineno or start)
    return best


def _import_lines(path: str, text: str) -> tuple[int, int] | None:
    lines = text.split("\n")
    if path.lower().endswith((".py", ".pyi")):
        try:
            rows = [n.end_lineno for n in ast.parse(text).body if isinstance(n, (ast.Import, ast.ImportFrom))]
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            rows = []
    else:
        rows = [i for i, x in enumerate(lines[:200], 1) if re.match(r"\s*(?:import\b|from\b|using\b|(?:const|let|var)\s.*\brequire\()", x)]
    return (1, min(max(rows), 120)) if rows else None


def visible_ranges(path: str, text: str, line: int, end_line: int) -> list[tuple[int, int]]:
    """Which lines the model may see, and therefore change. Small files are shown whole."""
    count = text.count("\n") + 1
    if count <= MAX_CONTEXT_LINES and len(text) <= MAX_CONTEXT_CHARS:
        return [(1, count)]
    line = min(max(1, line), count)
    end_line = min(max(line, end_line), line + 60, count)
    block = _enclosing_block(text, line, end_line) if path.lower().endswith((".py", ".pyi")) else None
    if block and block[1] - block[0] <= 250:
        wanted = [(max(1, block[0] - 15), min(count, block[1] + 15))]
    else:
        wanted = [(max(1, line - 80), min(count, end_line + 80))]
    imports = _import_lines(path, text)
    if imports:
        wanted.insert(0, imports)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(wanted):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


# ---------------------------------------------------------------- applying edits

def _closest(text: str, search: str) -> str:
    """A hint for the retry: the real text that looks most like what the model searched for."""
    lines = text.split("\n")
    size = search.count("\n") + 1
    first = search.split("\n")[0].strip()
    if not first or len(lines) > 5000:
        return ""
    scored = [(difflib.SequenceMatcher(None, x.strip(), first).ratio(), i) for i, x in enumerate(lines) if x.strip()]
    ratio, index = max(scored, default=(0.0, 0))
    return "\n".join(lines[index:index + size])[:600] if ratio > 0.6 else ""


def locate(text: str, search: str) -> tuple[int, int]:
    start = text.find(search)
    if start < 0:
        hint = _closest(text, search)
        raise EditError("The search text does not occur in the file exactly as written."
                        + (f" The closest existing text is:\n{hint}" if hint else ""))
    if text.find(search, start + 1) >= 0:
        raise EditError("The search text occurs more than once in the file. Include more surrounding lines so that it is unique.")
    return start, start + len(search)


def apply_edits(text: str, edits: list[dict], ranges: list[tuple[int, int]] | None = None) -> str:
    """Apply edits that were all written against the same `text`."""
    if not edits:
        raise EditError("No edits were returned.")
    if len(edits) > MAX_EDITS:
        raise EditError(f"Too many edits for one finding ({len(edits)}; the limit is {MAX_EDITS}).")
    spans = []
    for edit in edits:
        search, replace = edit["search"], edit["replace"]
        if not search.strip():
            raise EditError("An edit has an empty search text.")
        if search == replace:
            raise EditError("An edit does not change anything.")
        start, end = locate(text, search)
        if ranges is not None:
            first = text.count("\n", 0, start) + 1
            last = first + search.rstrip("\n").count("\n")
            if not any(a <= first and last <= b for a, b in ranges):
                raise EditError("An edit changes lines that were not part of the supplied source.")
        spans.append((start, end, replace))
    spans.sort()
    for before, after in zip(spans, spans[1:]):
        if after[0] < before[1]:
            raise EditError("Two edits change the same text. Combine them into one edit.")
    out, last_end = [], 0
    for start, end, replace in spans:
        out += [text[last_end:start], replace]
        last_end = end
    return "".join(out) + text[last_end:]


def combine(text: str, groups: list[list[dict]]) -> str:
    """Apply the edits of several accepted fixes to one file, one fix after another.

    An edit that an earlier fix already made, such as the same new import, is applied once.
    """
    done: set[tuple[str, str]] = set()
    for edits in groups:
        todo = [e for e in edits if (e["search"], e["replace"]) not in done]
        if todo:
            text = apply_edits(text, todo)
        done |= {(e["search"], e["replace"]) for e in edits}
    return text


def display_diff(path: str, old: str, new: str) -> str:
    """A standard unified diff, for reading. The push uses the edits, not this text."""
    out = [f"diff --git a/{path} b/{path}\n"]
    before, after = old.splitlines(keepends=True), new.splitlines(keepends=True)
    if "\x0c" in old + new or "\x0b" in old + new or any(c in old + new for c in "\x1c\x1d\x1e\x85\u2028\u2029"):
        before, after = re.findall(r"[^\n]*\n|[^\n]+$", old), re.findall(r"[^\n]*\n|[^\n]+$", new)
    for line in difflib.unified_diff(before, after, f"a/{path}", f"b/{path}", n=4):
        out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


# ---------------------------------------------------------------- safety checks

_SUPPRESSION = re.compile(
    r"(?i)#\s*nosec\b|#\s*noqa\b|nosemgrep|//\s*nolint|NOSONAR|eslint-disable|@ts-(?:ignore|nocheck)|#\s*type:\s*ignore|"
    r"pylint:\s*disable|pragma:\s*(?:no cover|allowlist)|gitleaks:allow|trivy:ignore|checkov:skip|bandit:\s*skip|codeql\[")
_RISKY = {
    "turns off TLS certificate checks": re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False|InsecureSkipVerify\s*:\s*true"),
    "runs a command through a shell": re.compile(r"shell\s*=\s*True|shell\s*:\s*true|os\.system\s*\(|os\.popen\s*\("),
    "runs text as code": re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|new\s+Function\s*\("),
    "loads an unsafe serialization format": re.compile(r"\b(?:pickle|cPickle|dill|cloudpickle|joblib|marshal)\.loads?\s*\(|\byaml\.(?:unsafe_load|full_load)\s*\(|weights_only\s*=\s*False|trust_remote_code\s*=\s*True"),
    "inserts HTML without escaping": re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|\|\s*safe\b|\bMarkup\s*\(|autoescape\s*=\s*False"),
    "allows every origin": re.compile(r"allow_origins\s*=\s*\[\s*[\"']\*|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*"),
}
_GUARD = re.compile(
    r"(?i)\b\w*(?:login_required|permission_required|require_?auth\w*|require_?role\w*|is_?authenticated|authenticate|authori[sz]e|check_permissions?|"
    r"has_permission|verify_(?:token|signature|password|jwt)|csrf\w*|sanitize\w*|validate\w*|escape|compare_digest)\b|"
    r"\bDepends\s*\(|\babort\s*\(\s*40[13]|status(?:_code)?\s*[=(:]\s*40[13]|\braise\s+\w*(?:Permission|Forbidden|Unauthorized)\w*")
# When the construct a spec is about is still there, the reviewer is told. It can be legitimate, so it is not refused.
_FLAGGED = {
    "tls-verification": "turns off TLS certificate checks",
    "unsafe-deserialization": "loads an unsafe serialization format",
    "command-injection": "runs a command through a shell",
    "code-injection": "runs text as code",
}


def _js_parser(path: str):
    try:
        from tree_sitter import Language, Parser
        if path.endswith((".ts", ".mts", ".cts")):
            import tree_sitter_typescript as grammar
            return Parser(Language(grammar.language_typescript()))
        if path.endswith(".tsx"):
            import tree_sitter_typescript as grammar
            return Parser(Language(grammar.language_tsx()))
        import tree_sitter_javascript as grammar
        return Parser(Language(grammar.language()))
    except Exception:  # an optional native package; the reviewer is told that syntax was not checked
        return None


def _syntax_state(path: str, text: str) -> tuple[bool | None, str]:
    """(valid, detail); valid is None when this file type cannot be checked here."""
    lower = path.lower()
    if lower.endswith((".py", ".pyi")):
        try:
            compile(text, "file.py", "exec", dont_inherit=True, flags=ast.PyCF_ONLY_AST)
            return True, ""
        except (SyntaxError, ValueError) as exc:
            return False, f"{getattr(exc, 'msg', None) or exc} (line {getattr(exc, 'lineno', None) or '?'})"
        except (RecursionError, MemoryError):
            return None, ""
    if lower.endswith(".json"):
        try:
            json.loads(text)
            return True, ""
        except ValueError as exc:
            return False, str(exc)
    if lower.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")):
        parser = _js_parser(lower)
        if parser is None:
            return None, ""
        root = parser.parse(text.encode("utf-8", "replace")).root_node
        if not root.has_error:
            return True, ""
        node = root
        while True:
            bad = next((c for c in node.children if c.has_error or c.is_missing), None)
            if bad is None:
                break
            node = bad
        return False, f"unexpected or missing code near line {node.start_point[0] + 1}"
    return None, ""


def _added(pattern: re.Pattern, old: str, new: str) -> bool:
    return len(pattern.findall(new)) > len(pattern.findall(old))


def _without_comments(path: str, text: str) -> str | None:
    if path.lower().endswith((".py", ".pyi")):
        try:
            return ast.dump(ast.parse(text))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return None
    return None


def check_change(path: str, old: str, new: str, spec: str = "") -> list[str]:
    """Refuse unsafe results with EditError; return notes that the reviewer should read.

    `old` and `new` are masked texts, so nothing here can put a secret into a message.
    """
    if old == new:
        raise EditError("The edits leave the file unchanged.")
    changed = [x for x in list(difflib.unified_diff(old.split("\n"), new.split("\n"), n=0, lineterm=""))[2:] if x[:1] in "+-"]
    if len(changed) > MAX_CHANGED_LINES:
        raise EditError(f"The change is too large for an automatic fix ({len(changed)} changed lines; the limit is {MAX_CHANGED_LINES}).")
    if "\x00" in new:
        raise EditError("The result contains binary data.")

    placeholders_before, placeholders_after = set(PLACEHOLDER.findall(old)), PLACEHOLDER.findall(new)
    if set(placeholders_after) - placeholders_before or any(placeholders_after.count(p) > old.count(p) for p in set(placeholders_after)):
        raise EditError("The new code copies or invents a masked secret. Read secrets from the environment instead.")
    if _added(re.compile(r"\[REDACTED|<REDACTED|REDACTED_"), old, new):
        raise EditError("The new code contains a redaction placeholder instead of real code.")
    if len(mask(new).values) > len(mask(old).values):
        raise EditError("The new code appears to contain a hardcoded credential. Read it from the environment instead.")

    if _added(_SUPPRESSION, old, new):
        raise EditError("The change hides the finding with a scanner or linter suppression instead of fixing it.")
    for what, pattern in _RISKY.items():
        if _added(pattern, old, new):
            raise EditError(f"The change adds code that {what}.")
    if len(_GUARD.findall(new)) < len(_GUARD.findall(old)):
        raise EditError("The change removes an authentication, authorization or validation step.")

    notes = check_syntax(path, old, new)
    before = _without_comments(path, old)
    if before is not None and before == _without_comments(path, new):
        raise EditError("Only comments or formatting changed, so the finding would remain.")
    flagged = _FLAGGED.get(spec)
    if flagged and len(_RISKY[flagged].findall(new)) >= len(_RISKY[flagged].findall(old)) > 0:
        notes.append(f"The file still contains code that {flagged}. Check that it is safe.")
    return notes


def check_syntax(path: str, old: str, new: str) -> list[str]:
    notes = []
    valid_before, _ = _syntax_state(path, old)
    valid_after, detail = _syntax_state(path, new)
    if valid_after is False and valid_before is not False:
        raise EditError(f"The result is not valid code: {detail}.")
    if valid_after is None:
        notes.append("The syntax of this file type is not checked automatically.")
    elif valid_after is False:
        notes.append("This file already had a syntax problem before the change, so the result could not be checked.")
    return notes
