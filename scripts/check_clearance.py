#!/usr/bin/env python3
"""Core4 clearance checks and deterministic conveyor-belt planning.

Python 3.10+ standard library only. This CLI never writes to GitHub.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from zoneinfo import ZoneInfo

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

CLEAR = "CLEAR"
HOLD_IN_PROGRESS = "HOLD_IN_PROGRESS"
HUMAN_REVIEW = "HUMAN_REVIEW"
SHA_RE = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}")
NUM = r"(?:0|[1-9][0-9]*)"
TAG_RE = re.compile(rf"v({NUM})\.({NUM})(?:\.({NUM}))?")
MAX_DOWNLOAD = 100 * 1024 * 1024
GATED_ACTIONS = {"readme", "upstream_pr"}


class ConfigError(ValueError):
    pass


class APIError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _FallbackTOML:
    """Strict parser for the TOML subset used by roster.toml, for Python 3.10."""

    def __init__(self, text: str):
        self.s = text
        self.i = 0
        self.root: dict[str, Any] = {}

    def fail(self, msg: str):
        line = self.s.count("\n", 0, self.i) + 1
        raise ConfigError(f"TOML line {line}: {msg}")

    def peek(self) -> str:
        return self.s[self.i:self.i + 1]

    def ws(self, newline: bool = False):
        while self.i < len(self.s):
            c = self.s[self.i]
            if c in " \t\r" or (newline and c == "\n"):
                self.i += 1
            elif newline and c == "#":
                self.comment()
            else:
                break

    def comment(self):
        if self.peek() == "#":
            while self.i < len(self.s) and self.s[self.i] != "\n":
                c = self.s[self.i]
                if (ord(c) < 32 and c not in "\t\r") or ord(c) == 127:
                    self.fail("control character in comment")
                self.i += 1

    def string(self) -> str:
        q = self.peek()
        if self.s.startswith(q * 3, self.i):
            self.fail("multiline strings are unsupported by the Python 3.10 parser")
        self.i += 1
        out = []
        escapes = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
        while self.i < len(self.s):
            c = self.s[self.i]
            self.i += 1
            if c == q:
                return "".join(out)
            if (ord(c) < 32 and c != "\t") or ord(c) == 127:
                self.fail("control character in string")
            if q == '"' and c == "\\":
                e = self.peek()
                self.i += 1
                if e in escapes:
                    out.append(escapes[e])
                elif e in ("u", "U"):
                    n = 4 if e == "u" else 8
                    h = self.s[self.i:self.i + n]
                    if not re.fullmatch(r"[0-9a-fA-F]{%d}" % n, h):
                        self.fail("invalid Unicode escape")
                    self.i += n
                    cp = int(h, 16)
                    if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                        self.fail("invalid Unicode code point")
                    out.append(chr(cp))
                else:
                    self.fail("invalid escape")
            else:
                out.append(c)
        self.fail("unterminated string")

    def key(self) -> str:
        self.ws()
        if self.peek() in ('"', "'"):
            return self.string()
        m = re.match(r"[A-Za-z0-9_-]+", self.s[self.i:])
        if not m:
            self.fail("expected a key")
        self.i += len(m.group())
        return m.group()

    def value(self) -> Any:
        self.ws()
        c = self.peek()
        if c in ('"', "'"):
            return self.string()
        if c == "{":
            self.i += 1
            table: dict[str, Any] = {}
            self.ws()
            if self.peek() == "}":
                self.i += 1
                return table
            while True:
                self.ws()
                k = self.key()
                self.ws()
                if self.peek() != "=":
                    self.fail("expected '=' in inline table")
                self.i += 1
                if k in table:
                    self.fail(f"duplicate key {k} in inline table")
                table[k] = self.value()
                self.ws()
                if self.peek() == ",":
                    self.i += 1
                    continue
                if self.peek() == "}":
                    self.i += 1
                    return table
                self.fail("expected ',' or '}' in inline table")
        if c == "[":
            self.i += 1
            arr = []
            self.ws(True)
            if self.peek() == "]":
                self.i += 1
                return arr
            while True:
                self.ws(True)
                arr.append(self.value())
                self.ws(True)
                if self.peek() == ",":
                    self.i += 1
                    self.ws(True)
                    if self.peek() == "]":
                        self.i += 1
                        return arr
                    continue
                if self.peek() == "]":
                    self.i += 1
                    return arr
                self.fail("expected array separator")
        m = re.match(r"[^\s,\]#]+", self.s[self.i:])
        if not m:
            self.fail("expected a value")
        token = m.group()
        self.i += len(token)
        if token in ("true", "false"):
            return token == "true"
        if re.fullmatch(r"[+-]?(?:0|[1-9](?:_?[0-9])*)", token):
            return int(token.replace("_", ""))
        self.fail(f"unsupported or invalid value {token!r}")

    def parse(self) -> dict[str, Any]:
        current = self.root
        while self.i < len(self.s):
            self.ws()
            c = self.peek()
            if not c:
                break
            if c == "\n":
                self.i += 1
                continue
            if c == "#":
                self.comment()
                continue
            if c == "[":
                array = self.s.startswith("[[", self.i)
                self.i += 2 if array else 1
                name = self.key()
                self.ws()
                end = "]]" if array else "]"
                if not self.s.startswith(end, self.i):
                    self.fail("invalid table header")
                self.i += len(end)
                if array:
                    if name not in self.root:
                        self.root[name] = []
                        self.arrays = getattr(self, "arrays", set()) | {name}
                    if not isinstance(self.root[name], list) or name not in getattr(self, "arrays", set()):
                        self.fail(f"duplicate or conflicting table {name}")
                    self.arrays = getattr(self, "arrays", set()) | {name}
                    current = {}
                    self.root[name].append(current)
                else:
                    if name in self.root:
                        self.fail(f"duplicate table {name}")
                    current = self.root[name] = {}
            else:
                k = self.key()
                self.ws()
                if self.peek() != "=":
                    self.fail("expected '='")
                self.i += 1
                if k in current:
                    self.fail(f"duplicate key {k}")
                current[k] = self.value()
            self.ws()
            self.comment()
            if self.i < len(self.s):
                if self.peek() != "\n":
                    self.fail("unexpected trailing content")
                self.i += 1
        return self.root


def safe_path(p: Any) -> bool:
    if not isinstance(p, str) or not p or "\\" in p or p.startswith("/"):
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in p):
        return False
    parts = p.split("/")
    return all(x not in ("", ".", "..") for x in parts)


def parse_time(value: Any) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})", value
    ):
        raise ConfigError(f"expected an ISO-8601 timestamp with timezone, got {value!r}")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as e:
        raise ConfigError(f"invalid timestamp {value!r}") from e


def version(tag: Any) -> tuple[int, int, int]:
    if not isinstance(tag, str):
        raise ConfigError(f"invalid release tag {tag!r}")
    m = TAG_RE.fullmatch(tag)
    if not m:
        raise ConfigError(f"invalid release tag {tag!r}; expected vMAJOR.MINOR[.PATCH]")
    return int(m[1]), int(m[2]), int(m[3] or 0)


def _table(obj: Any, where: str, required: set[str], optional: set[str] = frozenset()):
    if not isinstance(obj, dict):
        raise ConfigError(f"{where}: expected a table")
    unknown = set(obj) - required - set(optional)
    missing = required - set(obj)
    if unknown:
        raise ConfigError(f"{where}: unknown keys: {', '.join(sorted(map(str, unknown)))}")
    if missing:
        raise ConfigError(f"{where}: missing keys: {', '.join(sorted(missing))}")


def _str(v: Any, where: str, empty: bool = False):
    if not isinstance(v, str) or (not empty and not v.strip()):
        raise ConfigError(f"{where}: expected a {'string' if empty else 'nonempty string'}")
    if any((ord(c) < 32 and c not in "\n\t") or ord(c) == 127 for c in v):
        raise ConfigError(f"{where}: control characters are not allowed")


def _int(v: Any, where: str, minimum: int = 1):
    if type(v) is not int or v < minimum:
        raise ConfigError(f"{where}: expected integer >= {minimum}")


def _list(v: Any, where: str, kind=str, nonempty: bool = False):
    if not isinstance(v, list) or (nonempty and not v):
        raise ConfigError(f"{where}: expected {'nonempty ' if nonempty else ''}array")
    for x in v:
        if type(x) is not kind:
            raise ConfigError(f"{where}: invalid array element {x!r}")
        if kind is str:
            _str(x, where)
        elif kind is int:
            _int(x, where)
    if len(set(v)) != len(v):
        raise ConfigError(f"{where}: duplicate array elements")


def _repo(v: Any, where: str):
    if not isinstance(v, str) or not REPO_RE.fullmatch(v) or v.split("/")[1] in (".", ".."):
        raise ConfigError(f"{where}: invalid repository {v!r}")


PROJECT_REQUIRED = {
    "repo", "target_tag", "visibility", "required_checks", "required_rulesets",
    "spec_files", "required_checksums", "require_checksums", "require_attestation",
    "attestation_assets", "pending_actions", "notes",
}
PROJECT_OPTIONAL = {"core4_pr_label", "excluded_missing"}


def _project(p: dict, where: str, owner: str):
    _repo(p["repo"], where + ".repo")
    if p["repo"].split("/")[0].lower() != owner.lower():
        raise ConfigError(f"{where}.repo: repository must belong to {owner}")
    version(p["target_tag"])
    if p["visibility"] not in ("public", "private"):
        raise ConfigError(f"{where}.visibility: expected public or private")
    for k in ("required_checks", "spec_files", "required_checksums", "attestation_assets", "pending_actions"):
        _list(p[k], f"{where}.{k}", str, nonempty=k in ("required_checks", "spec_files"))
    _list(p["required_rulesets"], where + ".required_rulesets", int)
    for k in ("spec_files", "required_checksums"):
        for path in p[k]:
            if not safe_path(path):
                raise ConfigError(f"{where}.{k}: unsafe path {path!r}")
    for name in p["attestation_assets"]:
        if not safe_path(name) or "/" in name:
            raise ConfigError(f"{where}.attestation_assets: invalid asset name {name!r}")
    for k in ("require_checksums", "require_attestation"):
        if type(p[k]) is not bool:
            raise ConfigError(f"{where}.{k}: expected boolean")
    if set(p["pending_actions"]) - GATED_ACTIONS:
        raise ConfigError(f"{where}.pending_actions: allowed values are readme and upstream_pr")
    _str(p["notes"], where + ".notes", empty=True)
    if "core4_pr_label" in p:
        _str(p["core4_pr_label"], where + ".core4_pr_label")
    if "excluded_missing" in p:
        entries = p["excluded_missing"]
        if not isinstance(entries, list):
            raise ConfigError(f"{where}.excluded_missing: expected array of inline tables")
        for n, e in enumerate(entries):
            ew = f"{where}.excluded_missing[{n}]"
            if not isinstance(e, dict):
                raise ConfigError(f"{ew}: expected inline table with path and reason")
            extra = set(e) - {"path", "reason"}
            if extra:
                raise ConfigError(f"{ew}: unknown keys {sorted(extra)}")
            if "reason" not in e or not isinstance(e["reason"], str) or not e["reason"].strip():
                raise ConfigError(f"{ew}.reason: a non-empty reason is required")
            path = e.get("path")
            if not isinstance(path, str) or not path.strip():
                raise ConfigError(f"{ew}.path: expected a non-empty path")
            core = path[2:] if path.startswith("./") else path
            core = core[:-1] if core.endswith("/") else core
            if not safe_path(core):
                raise ConfigError(f"{ew}.path: unsafe path {path!r}")
            if core.strip("*") == "" or core in ("**",):
                raise ConfigError(f"{ew}.path: refusing a root-wide pattern {path!r}")


def validate_roster(roster: Any) -> dict:
    _table(roster, "roster", {"schema_version", "owner", "visibility", "create_kickoff_issues", "slots"},
           {"queue", "history"})
    if type(roster["schema_version"]) is not int or roster["schema_version"] != 1:
        raise ConfigError("roster.schema_version: expected 1")
    _str(roster["owner"], "roster.owner")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})", roster["owner"]):
        raise ConfigError("roster.owner: invalid GitHub owner")
    if roster["visibility"] not in ("public", "private"):
        raise ConfigError("roster.visibility: expected public or private")
    if type(roster["create_kickoff_issues"]) is not bool:
        raise ConfigError("roster.create_kickoff_issues: expected boolean")
    for k in ("slots", "queue", "history"):
        if not isinstance(roster.get(k, []), list):
            raise ConfigError(f"roster.{k}: expected array of tables")
    if len(roster["slots"]) != 4:
        raise ConfigError("roster.slots: exactly four slots are required")
    seen: set[str] = set()
    ids = []
    for kind in ("slots", "queue"):
        for n, p in enumerate(roster.get(kind, [])):
            where = f"{kind}[{n}]"
            if kind == "slots":
                _table(p, where, PROJECT_REQUIRED | {"id", "status", "cycle", "entered_at"},
                       PROJECT_OPTIONAL | {"released_commit", "review_codes"})
                _int(p["id"], where + ".id")
                ids.append(p["id"])
                _int(p["cycle"], where + ".cycle")
                if p["status"] not in ("in_progress", "cleared"):
                    raise ConfigError(f"{where}.status: invalid status {p['status']!r}")
                parse_time(p["entered_at"])
                if p["status"] == "cleared" and "released_commit" not in p:
                    raise ConfigError(f"{where}: cleared slot requires released_commit")
                if "released_commit" in p and (
                    not isinstance(p["released_commit"], str) or not SHA_RE.fullmatch(p["released_commit"])
                ):
                    raise ConfigError(f"{where}.released_commit: expected full commit SHA")
                if "review_codes" in p:
                    _list(p["review_codes"], where + ".review_codes")
            else:
                _table(p, where, PROJECT_REQUIRED, PROJECT_OPTIONAL)
            _project(p, where, roster["owner"])
            key = p["repo"].lower()
            if key in seen:
                raise ConfigError(f"{where}: duplicate repository {p['repo']}")
            seen.add(key)
    if sorted(ids) != [1, 2, 3, 4]:
        raise ConfigError("roster.slots: slot ids must be exactly 1, 2, 3, 4")
    events = set()
    history_keys = set()
    for n, h in enumerate(roster.get("history", [])):
        where = f"history[{n}]"
        _table(h, where, {"slot", "repo", "tag", "commit", "cleared_on"},
               {"rotation", "promoted_to", "event_id"})
        _int(h["slot"], where + ".slot")
        if h["slot"] > 4:
            raise ConfigError(f"{where}.slot: expected 1..4")
        _repo(h["repo"], where + ".repo")
        version(h["tag"])
        if not isinstance(h["commit"], str) or not SHA_RE.fullmatch(h["commit"]):
            raise ConfigError(f"{where}.commit: expected full commit SHA")
        try:
            if not isinstance(h["cleared_on"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", h["cleared_on"]):
                raise ValueError()
            datetime.strptime(h["cleared_on"], "%Y-%m-%d")
        except ValueError:
            raise ConfigError(f"{where}.cleared_on: expected YYYY-MM-DD") from None
        if "rotation" in h:
            _str(h["rotation"], where + ".rotation")
        extra = {"promoted_to", "event_id"} & set(h)
        if extra and len(extra) != 2:
            raise ConfigError(f"{where}: promoted_to and event_id must appear together")
        if extra:
            _repo(h["promoted_to"], where + ".promoted_to")
            if not isinstance(h["event_id"], str) or not re.fullmatch(r"[0-9a-f]{24}", h["event_id"]):
                raise ConfigError(f"{where}.event_id: invalid event id")
            if h["event_id"] in events:
                raise ConfigError(f"{where}: duplicate event id")
            events.add(h["event_id"])
        hk = (h["repo"].lower(), h["tag"], h["commit"])
        if hk in history_keys:
            raise ConfigError(f"{where}: duplicate history entry")
        history_keys.add(hk)
    return roster


def parse_roster(text: str, *, force_fallback: bool = False) -> dict:
    try:
        data = tomllib.loads(text) if tomllib is not None and not force_fallback else _FallbackTOML(text).parse()
    except (ValueError, TypeError) as e:
        if isinstance(e, ConfigError):
            raise
        raise ConfigError(f"invalid TOML: {e}") from e
    validate_roster(data)
    data.setdefault("queue", [])
    data.setdefault("history", [])
    return data


def load_roster(path: str | Path) -> dict:
    try:
        return parse_roster(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as e:
        raise ConfigError(f"cannot read roster {path}: {e}") from e


def _toml_value(v: Any) -> str:
    if type(v) is bool:
        return "true" if v else "false"
    if type(v) is int:
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False).replace("\x7f", "\\u007f")
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {_toml_value(x)}" for k, x in v.items()) + " }"
    raise ConfigError(f"cannot serialize {type(v).__name__}")


def dump_roster(roster: dict) -> str:
    validate_roster(roster)
    lines = ["# Core4 roster. Changes take effect only through a reviewed tracking-repository PR."]
    for k in ("schema_version", "owner", "visibility", "create_kickoff_issues"):
        lines.append(f"{k} = {_toml_value(roster[k])}")
    for section in ("slots", "queue", "history"):
        if section == "queue" and not roster.get("queue"):
            lines += ["", "# Ordered backlog is empty. Add [[queue]] entries for Heywood's next picks."]
        items = roster.get(section, [])
        if section == "slots":
            items = sorted(items, key=lambda x: x["id"])
        for item in items:
            lines += ["", f"[[{section}]]"]
            for k, v in item.items():
                lines.append(f"{k} = {_toml_value(v)}")
    return "\n".join(lines) + "\n"


def digest_json(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def _strip_yaml_comment(line: str) -> str:
    quote = None
    for i, c in enumerate(line):
        if quote:
            if c == "\\" and quote == '"' :
                continue
            if c == quote:
                # Ignore escaped double quotes.
                if quote == '"':
                    bs = 0
                    j = i - 1
                    while j >= 0 and line[j] == "\\":
                        bs += 1
                        j -= 1
                    if bs % 2:
                        continue
                quote = None
        elif c in ("'", '"'):
            # Apostrophes inside plain scalars are common; only treat quotes as
            # opening when they begin a token.
            if i == 0 or line[i - 1].isspace() or line[i - 1] in "[{,:-":
                quote = c
        elif c == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


PERMISSION_KEYS = {
    "actions", "artifact-metadata", "attestations", "checks", "contents", "deployments",
    "discussions", "id-token", "issues", "models", "packages", "pages", "pull-requests",
    "repository-projects", "security-events", "statuses",
}


def scan_workflow(path: str, content: str, *, action: bool = False) -> tuple[list[tuple[str, str]], list[str]]:
    """Conservatively inspect workflow/action YAML without third-party dependencies.

    Returns (issues, local action paths). Unsupported YAML that could hide a
    dependency is itself an issue.
    """
    issues: list[tuple[str, str]] = []
    local: list[str] = []

    def add(code: str, detail: str):
        item = (code, f"{path}: {detail}")
        if item not in issues:
            issues.append(item)

    if "\x00" in content:
        add("WORKFLOW_AMBIGUOUS", "NUL byte")
        return issues, local
    lines = content.splitlines()
    permissions = []
    for idx, raw in enumerate(lines):
        line = _strip_yaml_comment(raw).rstrip()
        if not line.strip():
            continue
        if re.match(r"^(?:---|\.\.\.)\s*$", line):
            add("WORKFLOW_AMBIGUOUS", f"line {idx + 1}: multiple or explicit YAML documents")
        if re.match(r"^\s*(?:<<\s*:|\?\s)", line):
            add("WORKFLOW_AMBIGUOUS", f"line {idx + 1}: YAML merge or explicit key")
        # Escaped quoted keys can disguise 'uses' or 'permissions'.
        for m in re.finditer(r'"([^"\n]*\\[^"\n]*)"\s*:', line):
            add("WORKFLOW_AMBIGUOUS", f"line {idx + 1}: escaped mapping key")
        if re.match(r"""^(?:permissions|'permissions'|"permissions")\s*:""", line):
            permissions.append(idx)
        for m in re.finditer(r"""(?:^|[\s{,\[-])(?:permissions|'permissions'|"permissions")\s*:\s*([^,}\n]*)""", line):
            val = _unquote(m.group(1))
            if val in ("write-all", "read-all"):
                add("WORKFLOW_PERMISSIONS", f"line {idx + 1}: broad permissions {val}")

        matches = list(re.finditer(
            r"""(?:^|[\s{,\[-])(?:uses|'uses'|"uses")\s*:\s*""", line
        ))
        for m in matches:
            rest = line[m.end():].strip()
            if rest.startswith(("'", '"')):
                q = rest[0]
                end = rest.find(q, 1)
                if end < 0:
                    add("WORKFLOW_AMBIGUOUS", f"line {idx + 1}: unterminated uses value")
                    continue
                ref = rest[1:end]
                tail = rest[end + 1:].strip()
                if tail and tail[0] not in ",}]":
                    add("WORKFLOW_AMBIGUOUS", f"line {idx + 1}: unexpected text after uses value")
            else:
                ref = re.split(r"[,}\]]", rest, maxsplit=1)[0].strip()
            if ref == "./" or ref == "." or ref.startswith("./"):
                target = ref[2:] if ref.startswith("./") else ""
                target = target.rstrip("/")
                if target and not safe_path(target):
                    add("WORKFLOW_AMBIGUOUS", f"line {idx + 1}: unsafe local action {ref}")
                else:
                    local.append(target)
                continue
            if not re.fullmatch(
                r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}", ref
            ) or ref.endswith("@" + "0" * 40):
                add("UNPINNED_ACTION", f"line {idx + 1}: {ref or '<missing value>'}")

        # Container and service images are executable dependencies too.
        for m in re.finditer(r"""(?:^|[\s{,\[-])(?:image|'image'|"image")\s*:\s*([^,}\n]*)""", line):
            image = _unquote(m.group(1))
            if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image):
                add("UNPINNED_CONTAINER", f"line {idx + 1}: {image or '<missing value>'}")
        m = re.match(r"^\s*container\s*:\s*(\S.*)$", line)
        if m:
            image = _unquote(m.group(1))
            if not image.startswith("{") and not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image):
                add("UNPINNED_CONTAINER", f"line {idx + 1}: {image}")

    if not action:
        if len(permissions) != 1:
            add("WORKFLOW_PERMISSIONS", "expected exactly one top-level permissions block")
        else:
            idx = permissions[0]
            val = lines[idx].split(":", 1)[1]
            val = _strip_yaml_comment(val).strip()
            if val == "{}":
                pass
            elif val:
                add("WORKFLOW_PERMISSIONS", f"invalid top-level permissions {val!r}")
            else:
                found = False
                seen = set()
                for raw in lines[idx + 1:]:
                    line = _strip_yaml_comment(raw).rstrip()
                    if not line.strip():
                        continue
                    if not line[0].isspace():
                        break
                    m = re.fullmatch(r"\s+([a-z-]+)\s*:\s*(read|write|none)\s*", line)
                    if not m or m.group(1) not in PERMISSION_KEYS or m.group(1) in seen:
                        add("WORKFLOW_PERMISSIONS", f"invalid permissions entry {line.strip()!r}")
                    else:
                        seen.add(m.group(1))
                        found = True
                if not found:
                    add("WORKFLOW_PERMISSIONS", "empty top-level permissions block; use {} for no permissions")
    return issues, local


def is_checksum(path: str) -> bool:
    name = PurePosixPath(path).name
    return name == "SHA256SUMS" or name.endswith(("-SHA256SUMS", "_SHA256SUMS", ".SHA256SUMS")) or name.endswith(".sha256")


EXCLUDED_ROW = re.compile(r"^\|\s*\x60([^\x60]+)\x60\s*\|")


def parse_excluded(data: bytes, base: str = "") -> dict[str, list[str]]:
    """Paths an EXCLUDED.md lists as deliberately left out.

    Only Markdown table rows whose first cell is one backticked entry count.
    Prose is never matched. Entries are anchored to the EXCLUDED.md location:
    base is "" for the repo root, or the manifest folder for an EXCLUDED.md
    next to a manifest.

    Returns {"exact": [...], "folders": [...], "globs": [...]}.
    A folder entry ends with "/" and covers only files under that exact folder.
    A glob entry contains *, ? or [ and is matched fnmatch-style on the full
    relative path, where * and ? do not cross "/" and ** (only when spelled
    out) does.
    """
    out: dict[str, list[str]] = {"exact": [], "folders": [], "globs": []}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return out
    for line in text.splitlines():
        m = EXCLUDED_ROW.match(line.strip())
        if not m:
            continue
        entry = m.group(1).strip()
        if entry.startswith("./"):
            entry = entry[2:]
        is_folder = entry.endswith("/")
        core = entry[:-1] if is_folder else entry
        if not safe_path(core):
            continue
        full = posixpath.join(base, core) if base else core
        if is_folder:
            out["folders"].append(full)
        elif any(c in core for c in "*?["):
            out["globs"].append(full)
        else:
            out["exact"].append(full)
    return out


def _glob_regex(pattern: str) -> "re.Pattern[str]":
    parts = pattern.split("/")
    rx = []
    for i, seg in enumerate(parts):
        if seg == "**":
            rx.append("(?:.+)?" if i == len(parts) - 1 else "(?:[^/]+/)*")
            continue
        piece = ""
        j = 0
        while j < len(seg):
            c = seg[j]
            if c == "*":
                piece += "[^/]*"
            elif c == "?":
                piece += "[^/]"
            elif c == "[":
                k = seg.find("]", j + 1)
                if k == -1:
                    piece += re.escape(c)
                else:
                    inner = seg[j + 1:k].replace("\\", "\\\\")
                    if inner.startswith("!"):
                        inner = "^" + inner[1:]
                    piece += "[" + inner + "]"
                    j = k
            else:
                piece += re.escape(c)
            j += 1
        rx.append(piece)
        if i != len(parts) - 1:
            rx.append("/")
    return re.compile("^" + "".join(rx) + "$")


def roster_exclusions(slot: dict) -> dict[str, list[str]]:
    """Classify a roster entry's excluded_missing list, anchored to the repo root."""
    out: dict[str, list[str]] = {"exact": [], "folders": [], "globs": []}
    for e in slot.get("excluded_missing") or []:
        entry = e["path"].strip()
        if entry.startswith("./"):
            entry = entry[2:]
        if entry.endswith("/"):
            out["folders"].append(entry[:-1])
        elif any(c in entry for c in "*?["):
            out["globs"].append(entry)
        else:
            out["exact"].append(entry)
    return out


def merge_exclusions(a: dict | list | None, b: dict[str, list[str]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"exact": [], "folders": [], "globs": []}
    for src in (a, b):
        if isinstance(src, list):
            out["exact"].extend(src)
        elif isinstance(src, dict):
            for key in out:
                out[key].extend(src.get(key, []))
    return out


def is_excluded(path: str, rules: dict[str, list[str]] | list[str] | None) -> bool:
    if not rules:
        return False
    if isinstance(rules, list):  # older snapshots: exact paths only
        return path in rules
    if path in rules.get("exact", []):
        return True
    for folder in rules.get("folders", []):
        if path.startswith(folder + "/"):
            return True
    for pattern in rules.get("globs", []):
        if _glob_regex(pattern).match(path):
            return True
    return False


def parse_checksums(data: bytes) -> list[tuple[str, str]]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("checksum manifest is not UTF-8") from e
    entries = []
    seen = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if not m:
            raise ValueError(f"line {n}: malformed SHA-256 entry")
        path = m.group(2)
        if path.startswith("./"):
            path = path[2:]
        if not safe_path(path):
            raise ValueError(f"line {n}: unsafe path {path!r}")
        if path in seen:
            raise ValueError(f"line {n}: duplicate path {path}")
        seen.add(path)
        entries.append((m.group(1).lower(), path))
    if not entries:
        raise ValueError("checksum manifest has no entries")
    return entries


@dataclass
class ClearanceDecision:
    slot: int
    repo: str
    decision: str
    reasons: list[str]
    details: list[str] = field(default_factory=list)
    head: str | None = None
    cycle: int = 1
    target_tag: str = ""
    released_at: str | None = None
    candidates: dict[str, Any] = field(default_factory=dict)
    config_digest: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def slot_config_digest(slot: dict) -> str:
    return digest_json({k: v for k, v in slot.items() if k != "review_codes"})


def evaluate_slot(slot_snapshot: dict) -> ClearanceDecision:
    """Pure evaluation of a normalized snapshot. Missing evidence never clears."""
    slot = slot_snapshot.get("slot", {})
    d = ClearanceDecision(
        slot=slot.get("id", 0), repo=slot.get("repo", ""), decision=HUMAN_REVIEW,
        reasons=[], head=slot_snapshot.get("head"), cycle=slot.get("cycle", 1),
        target_tag=slot.get("target_tag", ""), candidates=copy.deepcopy(slot_snapshot.get("candidates", {})),
        config_digest=slot_config_digest(slot),
    )
    hard: list[str] = []
    critical: list[str] = []
    pending: list[str] = []

    def issue(code: str, detail: str, *, always: bool = False):
        if code not in hard:
            hard.append(code)
        if always and code not in critical:
            critical.append(code)
        text = f"{code}: {detail}"
        if text not in d.details:
            d.details.append(text)

    def wait(code: str, detail: str):
        if code not in pending:
            pending.append(code)
        d.details.append(f"{code}: {detail}")

    try:
        _evaluate(slot_snapshot, slot, d, issue, wait)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        issue("SNAPSHOT_INVALID", f"incomplete or malformed evidence ({type(e).__name__}: {e})", always=True)

    if hard:
        tag = slot_snapshot.get("tag")
        release = slot_snapshot.get("release")
        attempting_exit = slot.get("status") == "cleared" or tag is not None or release is not None
        if attempting_exit or critical:
            d.decision = HUMAN_REVIEW
            d.reasons = sorted(hard)
        else:
            d.decision = HOLD_IN_PROGRESS
            d.reasons = sorted(set(pending + ["WORK_IN_PROGRESS"]))
            # Preserve pre-exit findings in details as advisories.
    elif pending:
        d.decision = HOLD_IN_PROGRESS
        d.reasons = sorted(pending)
    else:
        d.decision = CLEAR
        d.reasons = ["ALL_GATES_PASSED"]
    return d


def _target_supersedes_cycle_releases(s: dict, slot: dict) -> bool:
    """Accept earlier cycle releases only under a uniquely latest explicit target.

    The cycle must be strictly increasing in both semantic version and publication
    time. Missing or conflicting evidence leaves the original ambiguity in place.
    """
    try:
        target = slot.get("target_tag")
        target_version = version(target)
        entered = parse_time(slot["entered_at"])
        tag = s.get("tag")
        release = s.get("release")
        if not tag or tag.get("name") != target or not release or release.get("tag_name") != target:
            return False

        def published(r: dict) -> datetime:
            if r.get("draft") is not False or r.get("prerelease") is not False:
                raise ValueError("release is not final")
            return parse_time(r.get("published_at"))

        target_time = published(release)
        if target_time < entered:
            return False
        cycle = [(target_version, target_time)]
        names = set()
        for other in s["other_versions"]:
            name = other["name"]
            if name == target:
                continue
            if name in names:
                return False
            names.add(name)
            valid = bool(TAG_RE.fullmatch(name))
            if valid and version(name) >= target_version:
                return False
            if not other.get("new_since_entry"):
                continue
            if not valid:
                return False
            records = other.get("releases")
            if not isinstance(records, list) or len(records) != 1:
                return False
            earlier = records[0]
            if earlier.get("tag_name") != name:
                return False
            earlier_time = published(earlier)
            if earlier_time < entered:
                return False
            cycle.append((version(name), earlier_time))

        cycle.sort(key=lambda item: item[0])
        for previous, current in zip(cycle, cycle[1:]):
            if not (previous[0] < current[0] and previous[1] < current[1]):
                return False
        return len(cycle) > 1
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def _evaluate(s: dict, slot: dict, d: ClearanceDecision, issue, wait):
    for err in s.get("errors", []):
        issue("EVIDENCE_UNAVAILABLE", str(err), always=True)
    if s.get("errors"):
        return
    repo = s["repository"]
    head = s["head"]
    if not isinstance(head, str) or not SHA_RE.fullmatch(head):
        raise ValueError("invalid head SHA")
    if repo["full_name"].lower() != slot["repo"].lower():
        issue("REPOSITORY_MISMATCH", "repository identity changed", always=True)
    if repo["archived"] is not False:
        issue("REPOSITORY_ARCHIVED", "repository is archived", always=True)
    if repo["visibility"] != slot["visibility"]:
        issue("VISIBILITY_MISMATCH", f"expected {slot['visibility']}, found {repo['visibility']}", always=True)
    if repo["default_branch"] != "main":
        issue("DEFAULT_BRANCH_MISMATCH", "default branch is not main", always=True)
    if s.get("head_stable") is not True:
        issue("HEAD_CHANGED", "main changed while evidence was collected", always=True)

    for action in slot["pending_actions"]:
        issue("GATED_ACTION_PENDING", f"{action} requires Heywood's explicit approval", always=True)

    entered = parse_time(slot["entered_at"])
    target = slot["target_tag"]
    target_version = version(target)

    # CI: every required check must have completed successfully on this exact HEAD.
    checks = s["checks"]
    required = list(slot["required_checks"])
    for name in s.get("ruleset_required_checks", []):
        if name not in required:
            required.append(name)
    for name in required:
        matching = [c for c in checks if c["name"] == name]
        if not matching:
            issue("CI_MISSING", f"required check {name!r} is missing")
        for c in matching:
            if c.get("head_sha") != head:
                issue("CI_WRONG_COMMIT", f"{name!r} does not belong to HEAD")
            elif c.get("status") != "completed" or c.get("conclusion") != "success":
                issue("CI_NOT_GREEN", f"{name!r}: {c.get('status')}/{c.get('conclusion')}")

    # Merged Core4 PR since entry, reachable from current main.
    qualifying = []
    label = slot.get("core4_pr_label")
    for pr in s["pull_requests"]:
        if not pr.get("merged_at") or pr.get("base") != "main" or pr.get("on_main") is not True:
            continue
        if parse_time(pr["merged_at"]) < entered:
            continue
        if label and label not in pr.get("labels", []):
            continue
        qualifying.append(pr["number"])
    if not qualifying:
        wait("PR_NOT_MERGED", "no qualifying Core4 PR merged into main since slot entry")

    tag = s["tag"]
    release = s["release"]
    if tag is None:
        if release is not None or slot["status"] == "cleared":
            issue("TAG_MISSING", f"target tag {target} is missing")
        else:
            wait("TAG_NOT_CREATED", f"target tag {target} has not been created")
    else:
        if tag.get("name") != target:
            issue("TAG_MISMATCH", "tag name differs from target")
        if tag.get("annotated") is not True:
            issue("TAG_NOT_ANNOTATED", f"{target} is not an annotated tag")
        if tag.get("commit") != head:
            relation = tag.get("relation")
            if relation == "ahead":
                issue("UNRELEASED_COMMITS", f"main is ahead of {target}")
            else:
                issue("TAG_HEAD_MISMATCH", f"{target} does not point to main HEAD ({relation})")
        if slot.get("released_commit") and slot["released_commit"] != tag.get("commit"):
            issue("RECORDED_RELEASE_MISMATCH", "recorded release commit differs from target tag")

    if release is None:
        if tag is not None or slot["status"] == "cleared":
            issue("RELEASE_MISSING", f"no published GitHub Release for {target}")
        else:
            wait("RELEASE_NOT_PUBLISHED", f"release {target} has not been published")
    else:
        if release.get("tag_name") != target:
            issue("RELEASE_MISMATCH", "release tag differs from target")
        if release.get("draft") is not False or release.get("prerelease") is not False or not release.get("published_at"):
            issue("RELEASE_NOT_FINAL", f"{target} is not a final published release")
        else:
            d.released_at = release["published_at"]
            if parse_time(release["published_at"]) < entered:
                issue("RELEASE_BEFORE_ENTRY", f"{target} was published before this slot cycle")

    superseded = _target_supersedes_cycle_releases(s, slot)
    for other in s["other_versions"]:
        name = other["name"]
        if name == target:
            continue
        if TAG_RE.fullmatch(name) and version(name) >= target_version:
            issue("VERSION_NOT_INCREASING", f"target {target} is not newer than existing {name}", always=True)
        elif other.get("new_since_entry") and not superseded:
            issue("AMBIGUOUS_VERSION", f"another version {name} appeared since slot entry")

    rulesets = {r["id"]: r for r in s["rulesets"]}
    for rid in slot["required_rulesets"]:
        if rid not in rulesets:
            issue("RULESET_MISSING", f"required ruleset {rid} is missing", always=True)
    for r in s["rulesets"]:
        if r.get("enforcement") != "active":
            issue("RULESET_INACTIVE", f"ruleset {r['id']} ({r.get('name')}) is {r.get('enforcement')}", always=True)

    workflows = s["workflows"]
    if not any(re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", p) for p in workflows):
        issue("WORKFLOWS_MISSING", "no workflow files found")
    for path, content in sorted(workflows.items()):
        is_action = not re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
        issues, local = scan_workflow(path, content, action=is_action)
        for code, detail in issues:
            issue(code, detail)
        for target_path in local:
            candidates = [target_path] if target_path.endswith((".yml", ".yaml")) else [
                posixpath.join(target_path, "action.yml") if target_path else "action.yml",
                posixpath.join(target_path, "action.yaml") if target_path else "action.yaml",
            ]
            if not any(c in workflows for c in candidates):
                issue("LOCAL_ACTION_MISSING", f"{path}: local action ./{target_path} was not collected")

    files = s["files"]

    def check_file(path: str, collection: dict, kind: str):
        f = collection.get(path)
        if f is None:
            issue("ARTIFACT_MISSING", f"{kind} {path} is missing")
            return None
        if f.get("regular") is not True:
            issue("ARTIFACT_INVALID", f"{kind} {path} is not a regular file or uploaded asset")
        size = f.get("size")
        if type(size) is not int or size <= 0:
            issue("ARTIFACT_EMPTY", f"{kind} {path} is empty or has unknown size")
        sha = f.get("sha256")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            issue("ARTIFACT_INVALID", f"{kind} {path} has no verified SHA-256")
        if f.get("lfs"):
            issue("ARTIFACT_INVALID", f"{kind} {path} is an unresolved Git LFS pointer")
        return f

    for path in sorted(set(slot["spec_files"]) | set(s.get("discovered_specs", []))):
        check_file(path, files, "spec")

    assets = s["assets"]
    for name in sorted(assets):
        check_file(name, assets, "release asset")

    covered_files: set[str] = set()
    covered_assets: set[str] = set()
    manifests = s["manifests"]
    manifest_keys = {(m["kind"], m["path"]) for m in manifests}
    for path in slot["required_checksums"]:
        if ("repo", path) not in manifest_keys:
            issue("CHECKSUM_MISSING", f"required checksum manifest {path} is missing")
    for m in manifests:
        kind, path = m["kind"], m["path"]
        collection = files if kind == "repo" else assets
        check_file(path, collection, "checksum manifest")
        if m.get("error"):
            issue("CHECKSUM_INVALID", f"{kind}:{path}: {m['error']}")
            continue
        if not m.get("entries"):
            issue("CHECKSUM_INVALID", f"{kind}:{path}: no checksum entries")
        excluded = merge_exclusions(s.get("excluded_paths"), roster_exclusions(slot)) if kind == "repo" else {}
        for entry in m.get("entries", []):
            target_path = entry["path"]
            if kind == "repo" and target_path not in collection and "  (" in target_path:
                # Tolerate "<hash>  <path>  (note)" only if the path part is a real file
                # or an excluded path. The manifest file itself is not edited.
                candidate = target_path.split("  (", 1)[0].rstrip()
                if candidate and (candidate in collection or is_excluded(candidate, excluded)):
                    target_path = candidate
            if target_path not in collection and is_excluded(target_path, excluded):
                # Listed in EXCLUDED.md and absent: skip. A present file is still verified.
                continue
            f = check_file(target_path, collection, "checksummed file")
            if f is not None and f.get("sha256") != entry["sha256"]:
                issue("CHECKSUM_MISMATCH", f"{kind}:{path}: checksum mismatch for {target_path}")
            (covered_files if kind == "repo" else covered_assets).add(target_path)

    if slot["require_checksums"]:
        for path in sorted(set(slot["spec_files"]) | set(s.get("discovered_specs", []))):
            if path not in covered_files:
                issue("CHECKSUM_MISSING", f"spec {path} is not covered by a repository checksum manifest")
    for name in sorted(assets):
        if not is_checksum(name) and name not in covered_assets:
            issue("CHECKSUM_MISSING", f"release asset {name} is not covered by a release checksum manifest")

    if slot["require_attestation"]:
        subjects = slot["attestation_assets"] or [n for n in sorted(assets) if not is_checksum(n)]
        if not subjects:
            issue("ATTESTATION_MISSING", "attestation is required but there are no release assets to verify")
        for name in subjects:
            a = s["attestations"].get(name)
            f = assets.get(name)
            if not a or not f or a.get("verified") is not True:
                issue("ATTESTATION_FAILED", f"{name}: provenance attestation missing or unverified")
            elif (
                a.get("sha256") != f.get("sha256")
                or a.get("commit") != head
                or str(a.get("repo", "")).lower() != slot["repo"].lower()
            ):
                issue("ATTESTATION_FAILED", f"{name}: provenance does not match artifact, repository, and HEAD")



class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise APIError("refusing non-HTTPS redirect")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


class GitHub:
    def __init__(self, token: str | None = None):
        self.token = token if token is not None else (
            os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or os.environ.get("GITHUB_PUSH_TOKEN") or ""
        )
        self.opener = urllib.request.build_opener(_Redirects())
        self.cache: dict[str, bytes] = {}

    def request(self, path: str, *, method: str = "GET", body: Any = None,
                accept: str = "application/vnd.github+json", missing_ok: bool = False):
        if not path.startswith("/") or path.startswith("//"):
            raise APIError("API path must be relative to api.github.com")
        headers = {
            "Accept": accept,
            "User-Agent": "core4-autoswap",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request("https://api.github.com" + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=60) as resp:
                chunks = []
                total = 0
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_DOWNLOAD:
                        raise APIError(f"{method} {path}: response exceeds download limit")
                    chunks.append(chunk)
                raw = b"".join(chunks)
        except urllib.error.HTTPError as e:
            if missing_ok and e.code == 404:
                return None
            raise APIError(f"{method} {path}: HTTP {e.code}", e.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise APIError(f"{method} {path}: network error ({type(e).__name__})") from None
        if accept in ("application/vnd.github.raw+json", "application/octet-stream"):
            return raw
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            raise APIError(f"{method} {path}: invalid JSON response") from None

    def get(self, path: str, missing_ok: bool = False):
        return self.request(path, missing_ok=missing_ok)

    def pages(self, path: str, key: str | None = None, stop=None) -> list:
        out = []
        for page in range(1, 101):
            sep = "&" if "?" in path else "?"
            data = self.get(f"{path}{sep}per_page=100&page={page}")
            items = data[key] if key else data
            if not isinstance(items, list):
                raise APIError(f"GET {path}: expected a list")
            out.extend(items)
            if len(items) < 100 or (stop and items and stop(items[-1])):
                return out
        raise APIError(f"GET {path}: pagination limit exceeded")

    def blob(self, repo: str, sha: str) -> bytes:
        key = repo + ":" + sha
        if key not in self.cache:
            data = self.request(f"/repos/{repo}/git/blobs/{sha}", accept="application/vnd.github.raw+json")
            actual = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            if actual != sha:
                raise APIError(f"git blob integrity failure for {repo}:{sha}")
            self.cache[key] = data
        return self.cache[key]


def _q(s: str) -> str:
    return urllib.parse.quote(s, safe="")


def _visibility(meta: dict) -> str:
    if meta.get("visibility") in ("public", "private", "internal"):
        return meta["visibility"]
    return "private" if meta["private"] else "public"


def repository_info(api: GitHub, repo: str) -> dict:
    meta = api.get(f"/repos/{repo}")
    return {
        "full_name": meta["full_name"],
        "archived": meta["archived"],
        "visibility": _visibility(meta),
        "default_branch": meta["default_branch"],
    }


def collect_candidate(api: GitHub, candidate: dict) -> dict:
    try:
        return repository_info(api, candidate["repo"])
    except (APIError, KeyError, TypeError) as e:
        return {"error": str(e)}


def _file_record(data: bytes, regular: bool = True) -> dict:
    return {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "regular": regular,
        "lfs": data.startswith(b"version https://git-lfs.github.com/spec/v1"),
    }


def discover_specs(paths) -> list[str]:
    found = []
    for p in paths:
        parts = PurePosixPath(p).parts
        name = parts[-1].lower()
        if any(x.lower() in ("spec", "specs", "exports", "spec-exports") for x in parts[:-1]):
            found.append(p)
        elif ".spec." in name or name.startswith("c6.spec."):
            found.append(p)
    return sorted(found)


def verify_attestation(api: GitHub, repo: str, name: str, data: bytes, head: str) -> dict:
    result = {"verified": False, "sha256": hashlib.sha256(data).hexdigest(), "commit": head, "repo": repo}
    env = dict(os.environ)
    if api.token:
        env["GH_TOKEN"] = api.token
    try:
        with tempfile.TemporaryDirectory(prefix="core4-attest-") as tmp:
            p = Path(tmp) / "artifact"
            p.write_bytes(data)
            proc = subprocess.run(
                ["gh", "attestation", "verify", str(p), "--repo", repo,
                 "--source-digest", head, "--source-ref", "refs/heads/main",
                 "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json"],
                env=env, capture_output=True, text=True, timeout=120, check=False,
            )
        if proc.returncode != 0:
            return result
        verified = json.loads(proc.stdout)
        for item in verified:
            vr = item.get("verificationResult", {})
            statement = vr.get("statement", {})
            cert = vr.get("signature", {}).get("certificate", {})
            if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
                continue
            if cert.get("sourceRepositoryDigest") != head:
                continue
            if str(cert.get("sourceRepositoryURI", "")).lower() != ("https://github.com/" + repo).lower():
                continue
            if cert.get("sourceRepositoryRef") != "refs/heads/main":
                continue
            for subject in statement.get("subject", []):
                if subject.get("digest", {}).get("sha256") == result["sha256"]:
                    result["verified"] = True
                    return result
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        return result
    return result


def collect_slot(api: GitHub, slot: dict) -> dict:
    repo = slot["repo"]
    base = f"/repos/{repo}"
    s: dict[str, Any] = {"slot": copy.deepcopy(slot), "errors": []}
    try:
        s["repository"] = repository_info(api, repo)
        head = api.get(base + "/git/ref/heads/main")["object"]["sha"]
        s["head"] = head
        entered = parse_time(slot["entered_at"])

        runs = api.pages(base + f"/commits/{head}/check-runs?filter=latest", key="check_runs")
        # Keep the newest run for each (name, app, check suite). Different suites
        # remain independent, so a failure in one workflow cannot be hidden.
        latest: dict[tuple, dict] = {}
        for c in runs:
            key = (c["name"], (c.get("app") or {}).get("id"), (c.get("check_suite") or {}).get("id"))
            if key not in latest or c.get("id", 0) > latest[key].get("id", 0):
                latest[key] = c
        checks = [
            {"name": c["name"], "status": c["status"], "conclusion": c["conclusion"], "head_sha": c["head_sha"]}
            for c in latest.values()
        ]
        statuses = api.pages(base + f"/commits/{head}/statuses")
        seen_status = set()
        for st in sorted(statuses, key=lambda x: x.get("id", 0), reverse=True):
            name = st["context"]
            if name in seen_status:
                continue
            seen_status.add(name)
            checks.append({
                "name": name,
                "status": "completed" if st["state"] in ("success", "failure", "error") else st["state"],
                "conclusion": st["state"],
                "head_sha": head,
            })
        s["checks"] = checks

        prs = api.pages(
            base + "/pulls?state=closed&base=main&sort=updated&direction=desc",
            stop=lambda p: bool(p.get("updated_at")) and parse_time(p["updated_at"]) < entered,
        )
        s["pull_requests"] = []
        ancestry: dict[str, dict] = {}

        def compare(a: str, b: str) -> dict:
            key = a + "..." + b
            if key not in ancestry:
                if a == b:
                    ancestry[key] = {"status": "identical"}
                else:
                    ancestry[key] = api.get(base + f"/compare/{a}...{b}?per_page=1")
            return ancestry[key]

        for pr in prs:
            if not pr.get("merged_at") or parse_time(pr["merged_at"]) < entered:
                continue
            merge = pr.get("merge_commit_sha")
            on_main = bool(merge) and compare(merge, head)["status"] in ("identical", "ahead")
            s["pull_requests"].append({
                "number": pr["number"], "merged_at": pr["merged_at"], "base": pr["base"]["ref"],
                "on_main": on_main, "labels": [x["name"] for x in pr.get("labels", [])],
            })

        target = slot["target_tag"]
        refs = api.pages(base + "/git/matching-refs/tags/")
        # matching-refs is not consistently paginated by GitHub; also handle the
        # returned list as a whole.
        tag_refs = {r["ref"][len("refs/tags/"):]: r for r in refs if r["ref"].startswith("refs/tags/")}
        releases = api.pages(base + "/releases")
        target_ref = tag_refs.get(target)
        s["tag"] = None
        if target_ref:
            obj = target_ref["object"]
            annotated = obj["type"] == "tag"
            commit = obj["sha"]
            if annotated:
                tag_obj = api.get(base + f"/git/tags/{obj['sha']}")
                if tag_obj.get("tag") != target:
                    raise APIError(f"{repo}: annotated tag name mismatch")
                commit = tag_obj["object"]["sha"]
                if tag_obj["object"]["type"] != "commit":
                    raise APIError(f"{repo}: annotated tag does not directly reference a commit")
            elif obj["type"] != "commit":
                raise APIError(f"{repo}: tag does not reference a commit")
            relation = compare(commit, head)["status"]
            s["tag"] = {"name": target, "annotated": annotated, "commit": commit, "relation": relation}

        matching_releases = [r for r in releases if r["tag_name"] == target]
        if len(matching_releases) > 1:
            raise APIError(f"{repo}: multiple releases for {target}")
        rel = matching_releases[0] if matching_releases else None
        s["release"] = None if rel is None else {
            k: rel.get(k) for k in ("tag_name", "draft", "prerelease", "published_at")
        }
        others = []
        for name in sorted(set(tag_refs) | {r["tag_name"] for r in releases}):
            if name == target:
                continue
            new = False
            for r in releases:
                if r["tag_name"] == name and r.get("published_at") and parse_time(r["published_at"]) >= entered:
                    new = True
            others.append({"name": name, "new_since_entry": new,
                           "releases": [
                               {k: r.get(k) for k in ("tag_name", "draft", "prerelease", "published_at")}
                               for r in releases if r["tag_name"] == name
                           ]})
        s["other_versions"] = others

        rules = api.pages(base + "/rulesets?includes_parents=true")
        s["rulesets"] = [{"id": r["id"], "name": r.get("name", ""), "enforcement": r.get("enforcement")} for r in rules]
        effective = api.get(base + "/rules/branches/main")
        s["ruleset_required_checks"] = sorted({
            c["context"]
            for rule in effective if rule.get("type") == "required_status_checks"
            for c in rule.get("parameters", {}).get("required_status_checks", [])
        })

        tree = api.get(base + f"/git/trees/{head}?recursive=1")
        if tree.get("truncated") is not False:
            raise APIError(f"{repo}: git tree is truncated or completeness is unknown")
        entries = {e["path"]: e for e in tree["tree"] if e.get("type") != "tree"}

        def read_repo(path: str) -> bytes | None:
            e = entries.get(path)
            if e is None or e.get("type") != "blob":
                return None
            return api.blob(repo, e["sha"])

        files: dict[str, dict] = {}

        def record(path: str) -> bytes | None:
            e = entries.get(path)
            data = read_repo(path)
            if data is not None:
                files[path] = _file_record(data, e.get("mode") in ("100644", "100755"))
            return data

        workflows: dict[str, str] = {}
        queue = sorted(p for p in entries if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", p))
        while queue:
            path = queue.pop(0)
            if path in workflows:
                continue
            data = read_repo(path)
            if data is None or entries[path].get("mode") not in ("100644", "100755"):
                raise APIError(f"{repo}: workflow/action {path} is not a regular file")
            content = data.decode("utf-8")
            workflows[path] = content
            is_action = not re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path)
            _, local = scan_workflow(path, content, action=is_action)
            for loc in local:
                candidates = [loc] if loc.endswith((".yml", ".yaml")) else [
                    posixpath.join(loc, "action.yml") if loc else "action.yml",
                    posixpath.join(loc, "action.yaml") if loc else "action.yaml",
                ]
                existing = [c for c in candidates if c in entries]
                if len(existing) > 1:
                    raise APIError(f"{repo}: ambiguous local action ./{loc}")
                queue.extend(existing)
        s["workflows"] = workflows

        s["discovered_specs"] = discover_specs(entries)
        for path in sorted(set(slot["spec_files"]) | set(s["discovered_specs"])):
            record(path)

        manifests = []

        def add_manifest(kind: str, path: str, data: bytes | None, loader):
            m = {"kind": kind, "path": path, "entries": [], "error": None}
            manifests.append(m)
            if data is None:
                m["error"] = "manifest missing"
                return
            try:
                parsed = parse_checksums(data)
            except ValueError as e:
                m["error"] = str(e)
                return
            parent = posixpath.dirname(path) if kind == "repo" else ""
            for sha, name in parsed:
                full = posixpath.join(parent, name) if parent else name
                m["entries"].append({"path": full, "sha256": sha})
                loader(full)

        for path in sorted(set(p for p in entries if is_checksum(p)) | set(slot["required_checksums"])):
            add_manifest("repo", path, record(path), record)

        # Paths that a root or manifest-adjacent EXCLUDED.md lists as left out on purpose.
        excluded: dict[str, set[str]] = {"exact": set(), "folders": set(), "globs": set()}
        excluded_files = {"EXCLUDED.md"}
        for m in manifests:
            if m["kind"] == "repo":
                parent = posixpath.dirname(m["path"])
                excluded_files.add(posixpath.join(parent, "EXCLUDED.md") if parent else "EXCLUDED.md")
        for path in sorted(excluded_files):
            if path in entries:
                data = read_repo(path)
                if data is not None:
                    excl_base = posixpath.dirname(path)
                    parsed = parse_excluded(data, excl_base)
                    for key in excluded:
                        excluded[key].update(parsed[key])
        s["excluded_paths"] = {key: sorted(excluded[key]) for key in excluded}

        # Load the path part of "<path>  (note)" entries so evaluation can see whether it exists.
        for m in manifests:
            if m["kind"] != "repo":
                continue
            for entry in m["entries"]:
                if "  (" in entry["path"]:
                    candidate = entry["path"].split("  (", 1)[0].rstrip()
                    if candidate and safe_path(candidate):
                        record(candidate)

        assets: dict[str, dict] = {}
        asset_data: dict[str, bytes] = {}
        if rel is not None:
            release_assets = api.pages(base + f"/releases/{rel['id']}/assets")
            for a in release_assets:
                name = a["name"]
                if name in assets:
                    raise APIError(f"{repo}: duplicate release asset {name}")
                data = api.request(base + f"/releases/assets/{a['id']}", accept="application/octet-stream")
                rec = _file_record(data, a.get("state") == "uploaded" and a.get("size") == len(data))
                declared = a.get("digest")
                if declared and declared != "sha256:" + rec["sha256"]:
                    rec["regular"] = False
                assets[name] = rec
                asset_data[name] = data
            for name in sorted(asset_data):
                if is_checksum(name):
                    add_manifest("release", name, asset_data[name], lambda _: None)
        s["files"] = files
        s["assets"] = assets
        s["manifests"] = manifests
        s["attestations"] = {}
        if slot["require_attestation"]:
            subjects = slot["attestation_assets"] or [n for n in sorted(assets) if not is_checksum(n)]
            for name in subjects:
                if name in asset_data:
                    s["attestations"][name] = verify_attestation(api, repo, name, asset_data[name], head)

        s["head_stable"] = api.get(base + "/git/ref/heads/main")["object"]["sha"] == head
    except (APIError, KeyError, TypeError, ValueError, UnicodeError) as e:
        s["errors"].append(f"{repo}: {e}")
    return s


def collect_all(api: GitHub, roster: dict) -> dict:
    slots = [collect_slot(api, slot) for slot in sorted(roster["slots"], key=lambda x: x["id"])]
    candidates = {q["repo"]: collect_candidate(api, q) for q in roster.get("queue", [])}
    return {"schema_version": 1, "slots": slots, "candidates": candidates}



def _review(slot: dict, codes: list[str], details: list[str] | None = None) -> dict:
    codes = sorted(set(codes))
    identity = digest_json({"slot": slot["id"], "repo": slot["repo"], "cycle": slot["cycle"], "codes": codes})[:24]
    return {
        "slot": slot["id"],
        "repo": slot["repo"],
        "codes": codes,
        "details": list(details or []),
        "labels": ["needs-human-review"],
        "id": identity,
    }


def kickoff_payload(event: dict, notes: str = "") -> dict:
    marker = f"<!-- core4-kickoff:{event['event_id']} -->"
    return {
        "event_id": event["event_id"],
        "title": f"Core4 kickoff: Slot {event['slot']} — {event['incoming']}",
        "body": (
            f"{marker}\n"
            f"Slot {event['slot']} moves from `{event['outgoing']}` to `{event['incoming']}`.\n\n"
            f"Outgoing release: `{event['tag']}` at `{event['commit']}`.\n\n"
            + (f"Goal: {notes}\n\n" if notes else "")
            + "This issue tracks work in the Core4 tracking repository. "
              "It does not modify the target repository. README changes and upstream PRs "
              "still require Heywood's explicit approval."
        ),
        "labels": ["core4-kickoff"],
    }


def apply_autoswap(roster: dict, decisions) -> tuple[dict, list[dict], list[dict]]:
    """Compute a proposed roster without mutating inputs or contacting GitHub."""
    validate_roster(roster)
    new = copy.deepcopy(roster)
    new.setdefault("queue", [])
    new.setdefault("history", [])
    if isinstance(decisions, dict):
        decisions = list(decisions.values())
    by_slot: dict[int, ClearanceDecision] = {}
    for raw in decisions:
        d = ClearanceDecision(**raw) if isinstance(raw, dict) else raw
        if not isinstance(d, ClearanceDecision):
            raise ConfigError("decisions must contain ClearanceDecision objects")
        if d.slot in by_slot:
            raise ConfigError(f"duplicate decision for slot {d.slot}")
        if d.decision not in (CLEAR, HOLD_IN_PROGRESS, HUMAN_REVIEW):
            raise ConfigError(f"invalid decision {d.decision!r}")
        by_slot[d.slot] = d
    unknown = set(by_slot) - {1, 2, 3, 4}
    if unknown:
        raise ConfigError(f"decisions for unknown slots: {sorted(unknown)}")

    events: list[dict] = []
    reviews: list[dict] = []
    new["slots"] = sorted(new["slots"], key=lambda x: x["id"])
    for index, slot in enumerate(new["slots"]):
        d = by_slot.get(slot["id"])
        if d is None:
            continue
        if d.repo.lower() != slot["repo"].lower() or d.cycle != slot["cycle"]:
            # A decision from a previous occupant is stale.
            continue
        if d.config_digest != slot_config_digest(slot):
            reviews.append(_review(slot, ["STALE_DECISION"], ["Slot configuration changed after evaluation."]))
            slot["review_codes"] = ["STALE_DECISION"]
            continue

        def block(codes, details=None):
            r = _review(slot, codes, details)
            reviews.append(r)
            slot["review_codes"] = r["codes"]

        if d.decision == HOLD_IN_PROGRESS:
            slot.pop("review_codes", None)
            continue
        if d.decision == HUMAN_REVIEW:
            block(d.reasons or ["UNSPECIFIED_REVIEW"], d.details)
            continue

        if slot["pending_actions"]:
            block(["GATED_ACTION_PENDING"], ["README changes and upstream PRs require Heywood's approval."])
            continue
        if not d.head or not SHA_RE.fullmatch(d.head) or not d.released_at or d.target_tag != slot["target_tag"]:
            block(["DECISION_INCOMPLETE"], ["Clear decision lacks release evidence."])
            continue

        slot["status"] = "cleared"
        slot["released_commit"] = d.head
        if not new["queue"]:
            block(["QUEUE_EMPTY"], ["Slot is clear, but Heywood has not queued a successor. The current repository remains in the slot."])
            continue

        candidate = new["queue"][0]
        info = d.candidates.get(candidate["repo"])
        codes = []
        details = []
        if not info or info.get("error"):
            codes.append("INCOMING_UNAVAILABLE")
            details.append("Could not verify the next queued repository.")
        else:
            if str(info.get("full_name", "")).lower() != candidate["repo"].lower():
                codes.append("INCOMING_MISMATCH")
                details.append("Incoming repository identity differs from the queue.")
            if info.get("archived") is not False:
                codes.append("INCOMING_ARCHIVED")
                details.append(f"{candidate['repo']} is archived.")
            if info.get("visibility") != candidate["visibility"] or candidate["visibility"] != roster["visibility"]:
                codes.append("INCOMING_VISIBILITY_MISMATCH")
                details.append(f"{candidate['repo']} visibility does not match the roster.")
            if info.get("default_branch") != "main":
                codes.append("INCOMING_BRANCH_MISMATCH")
                details.append(f"{candidate['repo']} default branch is not main.")
        if candidate["pending_actions"]:
            codes.append("GATED_ACTION_PENDING")
            details.append("Incoming repository has a README or upstream-PR action awaiting Heywood's approval.")
        if codes:
            # Preserve FIFO order; do not silently skip a blocked candidate.
            block(codes, details)
            continue

        event_id = digest_json({
            "slot": slot["id"], "repo": slot["repo"], "cycle": slot["cycle"],
            "tag": slot["target_tag"], "commit": d.head, "incoming": candidate["repo"],
        })[:24]
        released = parse_time(d.released_at)
        cleared_on = released.astimezone(ZoneInfo("America/New_York")).date().isoformat()
        event = {
            "event_id": event_id, "slot": slot["id"], "outgoing": slot["repo"],
            "incoming": candidate["repo"], "tag": slot["target_tag"], "commit": d.head,
        }
        new["history"].append({
            "slot": slot["id"], "repo": slot["repo"], "tag": slot["target_tag"],
            "commit": d.head, "cleared_on": cleared_on,
            "promoted_to": candidate["repo"], "event_id": event_id,
        })
        incoming = copy.deepcopy(new["queue"].pop(0))
        previous_cycles = [
            h for h in new["history"] if h["repo"].lower() == candidate["repo"].lower()
        ]
        incoming.update({
            "id": slot["id"], "status": "in_progress",
            "cycle": len(previous_cycles) + 1,
            "entered_at": released.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
        new["slots"][index] = incoming
        events.append(event)
    validate_roster(new)
    return new, events, reviews


def _md(value: Any) -> str:
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\n", " ").replace("`", "'")


def render_board(roster: dict) -> str:
    validate_roster(roster)
    lines = [
        "<!-- Generated by scripts/check_clearance.py from roster.toml. Do not edit by hand. -->",
        "# Core4 Board", "",
        "## Active slots", "",
        "| Slot | Repository | Status | Target | Commit | Review |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for s in sorted(roster["slots"], key=lambda x: x["id"]):
        commit = s.get("released_commit", "")
        commit_text = f"`{commit[:7]}`" if commit else "—"
        review = ", ".join(f"`{_md(c)}`" for c in s.get("review_codes", [])) or "—"
        lines.append(
            f"| {s['id']} | [{s['repo']}](https://github.com/{s['repo']}) | {_md(s['status'])} "
            f"| `{s['target_tag']}` | {commit_text} | {review} |"
        )
    notes = [s for s in sorted(roster["slots"], key=lambda x: x["id"]) if s["notes"]]
    if notes:
        lines += ["", "### Notes", ""]
        lines += [f"- Slot {s['id']}: {_md(s['notes'])}" for s in notes]
    lines += ["", "## Backlog", ""]
    if roster.get("queue"):
        lines += ["| Order | Repository | Target |", "| --- | --- | --- |"]
        for i, q in enumerate(roster["queue"], 1):
            lines.append(f"| {i} | [{q['repo']}](https://github.com/{q['repo']}) | `{q['target_tag']}` |")
    else:
        lines.append("No repositories queued. Cleared slots remain in place until Heywood adds a successor.")
    lines += ["", "## History", ""]
    if roster.get("history"):
        lines += ["| Slot | Repository | Release | Commit | Cleared (ET) | Successor |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for h in roster["history"]:
            successor = _md(h.get("promoted_to", "—"))
            lines.append(
                f"| {h['slot']} | [{h['repo']}](https://github.com/{h['repo']}) | `{h['tag']}` "
                f"| `{h['commit'][:7]}` | {h['cleared_on']} | {successor} |"
            )
    else:
        lines.append("No previous slots recorded.")
    lines += ["", "README changes and upstream pull requests always require Heywood's explicit approval.", ""]
    return "\n".join(lines)


def decisions_from_snapshot(roster: dict, snapshot: dict) -> list[ClearanceDecision]:
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != 1:
        raise ConfigError("invalid snapshot format")
    slots = {s["id"]: s for s in roster["slots"]}
    out = []
    seen = set()
    for raw in snapshot.get("slots", []):
        s = copy.deepcopy(raw)
        sid = s.get("slot", {}).get("id")
        if sid not in slots or sid in seen:
            raise ConfigError("snapshot contains an unknown or duplicate slot")
        seen.add(sid)
        if s["slot"] != slots[sid]:
            raise ConfigError(f"snapshot for slot {sid} does not match the current roster")
        s["candidates"] = copy.deepcopy(snapshot.get("candidates", {}))
        out.append(evaluate_slot(s))
    if seen != set(slots):
        raise ConfigError("snapshot must contain all four slots")
    return out


def atomic_write(path: str | Path, content: str):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def build_plan(roster: dict, decisions: list[ClearanceDecision]) -> tuple[dict, dict]:
    new, events, reviews = apply_autoswap(roster, decisions)
    queue = {q["repo"]: q for q in roster.get("queue", [])}
    kickoffs = [
        kickoff_payload(e, queue[e["incoming"]]["notes"])
        for e in events
    ] if roster["create_kickoff_issues"] else []
    changed = new != roster
    plan = {
        "schema_version": 1,
        "base_digest": digest_json(roster),
        "result_digest": digest_json(new),
        "changed": changed,
        "decisions": [d.to_dict() for d in decisions],
        "swaps": events,
        "reviews": reviews,
        "kickoffs": kickoffs,
        "roster": new,
        "board": render_board(new),
    }
    plan["plan_id"] = digest_json({
        "base": plan["base_digest"], "result": plan["result_digest"],
        "reviews": [r["id"] for r in reviews],
    })[:24]
    return new, plan


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--roster", default="roster.toml", help="path to roster.toml")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--validate", action="store_true", help="validate roster without network access")
    mode.add_argument("--dry-run", action="store_true", help="evaluate and print a plan; do not change roster or board")
    mode.add_argument("--apply", action="store_true", help="write the proposed roster and board to local files")
    mode.add_argument("--render-board", action="store_true", help="regenerate the board from the roster")
    mode.add_argument("--check-board", action="store_true", help="fail if the board differs from the roster")
    p.add_argument("--write-board", metavar="PATH", help="board output path")
    p.add_argument("--board", default="BOARD.md", help="board path for --check-board")
    p.add_argument("--output-json", metavar="PATH", help="write the plan as JSON")
    p.add_argument("--snapshot", metavar="PATH", help="read previously collected evidence instead of calling GitHub")
    p.add_argument("--save-snapshot", metavar="PATH", help="save collected evidence")
    args = p.parse_args(argv)
    try:
        roster = load_roster(args.roster)
        if args.validate:
            if args.write_board or args.output_json or args.snapshot or args.save_snapshot:
                p.error("--validate only validates the roster")
            print(f"Valid roster: {args.roster}")
            return 0
        if args.render_board:
            atomic_write(args.write_board or args.board, render_board(roster))
            return 0
        if args.check_board:
            path = Path(args.write_board or args.board)
            if not path.is_file() or path.read_text(encoding="utf-8") != render_board(roster):
                print(f"Board is missing or out of date: {path}", file=sys.stderr)
                return 1
            print(f"Board is up to date: {path}")
            return 0
        if args.dry_run and args.write_board:
            p.error("--dry-run cannot write the board; use --apply")
        if args.snapshot:
            snapshot = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        else:
            snapshot = collect_all(GitHub(), roster)
        decisions = decisions_from_snapshot(roster, snapshot)
        new, plan = build_plan(roster, decisions)
        paths = [Path(x).resolve() for x in (args.roster, args.write_board, args.output_json, args.save_snapshot) if x]
        if len(paths) != len(set(paths)):
            raise ConfigError("roster, board, plan, and snapshot paths must be distinct")
        if args.save_snapshot:
            atomic_write(args.save_snapshot, json.dumps(snapshot, indent=2, sort_keys=True) + "\n")
        if args.output_json:
            atomic_write(args.output_json, json.dumps(plan, indent=2, sort_keys=True) + "\n")
        if args.apply:
            if new != roster:
                atomic_write(args.roster, dump_roster(new))
            atomic_write(args.write_board or args.board, render_board(new))
        for d in decisions:
            print(f"Slot {d.slot} {d.repo}: {d.decision} ({', '.join(d.reasons)})")
        for r in plan["reviews"]:
            if r["codes"] == ["QUEUE_EMPTY"] or any(c.startswith("INCOMING_") for c in r["codes"]):
                print(f"Slot {r['slot']} review: {', '.join(r['codes'])}")
        print(f"{'Applied locally' if args.apply else 'Dry run'}: {len(plan['swaps'])} swap(s), {len(plan['reviews'])} review item(s).")
        return 0
    except (ConfigError, APIError, OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
