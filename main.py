"""Audit a repository for leaked secrets and risky settings.

Read-only: files, the git index and git history are never modified. Designed to
run as a pre-commit hook (``--staged``) or as a CI step.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from math import log2
from pathlib import Path, PurePosixPath

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    "vendor",
    ".next",
    ".nuxt",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock", ".snap")
SKIP_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "composer.lock",
    "go.sum",
}
MAX_BYTES = 1_000_000
MAX_LINE = 2_000
HISTORY_COMMITS = 200
BASELINE_NAME = ".audit-baseline.json"
BASELINE_VERSION = 2
KDF_NAME = "pbkdf2-sha256"
KDF_ITERATIONS = 600_000
KDF_MIN_ITERATIONS = 100_000
KDF_MAX_ITERATIONS = 1_000_000
SALT_BYTES = 16
MIN_ENTROPY = 3.0

SEVERITIES = ("critical", "high", "medium", "low")
RANK = {name: index for index, name in enumerate(SEVERITIES)}

# (severity, rule, message, pattern) for values that are unambiguous secrets.
SECRET_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "critical",
        "private-key",
        "Private key material",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "critical",
        "aws-access-key",
        "AWS access key id",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "critical",
        "github-token",
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    (
        "critical",
        "stripe-live-key",
        "Stripe live secret key",
        re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"),
    ),
    (
        "critical",
        "slack-token",
        "Slack token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    (
        "high",
        "google-api-key",
        "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "high",
        "openai-key",
        "OpenAI API key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{24,}\b"),
    ),
    (
        "high",
        "jwt",
        "JSON Web Token",
        re.compile(
            r"(?<![A-Za-z0-9_])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
    ),
]

# Assignments like `api_key = "<value>"`; only reported when the value looks real.
GENERIC_CREDENTIAL = (
    "medium",
    "hardcoded-credential",
    "Hardcoded credential",
    re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret)"
        r"\b\s*[:=]\s*['\"]([^'\"\n]{8,})['\"]"
    ),
)

# (severity, rule, message, pattern) for dangerous settings rather than secrets.
PATTERN_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "high",
        "tls-verification-off",
        "TLS verification disabled",
        re.compile(r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b"),
    ),
    (
        "medium",
        "curl-insecure",
        "curl called without certificate checks",
        re.compile(r"\bcurl\b[^\n]*\s(?:-k|--insecure)\b"),
    ),
    (
        "medium",
        "world-writable",
        "World-writable permissions",
        re.compile(r"\bchmod\s+(?:-R\s+)?777\b"),
    ),
    (
        "low",
        "debug-on",
        "Debug mode enabled",
        re.compile(r"\bDEBUG\s*=\s*True\b"),
    ),
    (
        "low",
        "pickle-loads",
        "Unsafe deserialization",
        re.compile(r"\bpickle\.loads?\("),
    ),
    (
        "low",
        "cors-wildcard",
        "Wildcard CORS origin",
        re.compile(r"(?i)access-control-allow-origin['\"]?\s*[:=,]\s*['\"]\*['\"]"),
    ),
]

# (filename pattern, severity, message) for files that usually hold credentials.
SENSITIVE_FILES: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"^\.env$|^\.env\.(?!example$|sample$|template$)"),
        "high",
        "Environment file with secrets",
    ),
    (re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519)$"), "critical", "SSH private key"),
    (
        re.compile(r"^(?:credentials|service[-_]?account[^/\\]*)\.json$"),
        "high",
        "Cloud credentials file",
    ),
    (re.compile(r"\.(?:p12|pfx|jks|keystore)$"), "high", "Key store file"),
    (re.compile(r"^(?:\.netrc|_netrc)$"), "medium", "netrc credentials"),
    (re.compile(r"^\.htpasswd$"), "medium", "htpasswd file"),
    (re.compile(r"\.pem$"), "low", "PEM file (may hold a private key)"),
]

# Values that are obviously not secrets, or are documented examples.
PLACEHOLDER = re.compile(
    r"(?i)(example|sample|dummy|placeholder|changeme|change_me|your[_-]|xxx|fake|"
    r"redacted|_here|\$\{|\{\{|<[^>]+>|\.\.\.)"
)
NON_SECRET_VALUE = re.compile(
    r"(?i)^(?:"
    r"[a-z][a-z0-9+.-]*/[a-z0-9+.-]+"  # media type: application/json
    r"|https?://\S+"  # plain URL
    r"|bearer\s+\S+"  # header prefix
    r"|[\w-]+\.(?:json|ya?ml|txt|py|js|ts|env|pem|key|cfg|ini|toml|md|html?|css)"
    r")$"
)
KNOWN_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE"}

# Where each noisy rule makes sense.
GENERIC_SKIP_PATH = re.compile(
    r"(^|/)(tests?|testing|testdata|fixtures?|examples?|samples?|docs?|mocks?|__mocks__|spec)/",
    re.IGNORECASE,
)
DEBUG_ONLY_PATH = re.compile(
    r"(^|/)(settings|config|configuration|local_settings|development)(\.\w+)?$"
    r"|\.(ini|cfg|toml|ya?ml|env|conf)$",
    re.IGNORECASE,
)
DOC_PATH = re.compile(r"\.(md|markdown|rst|adoc|txt)$", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    severity: str
    rule: str
    path: str
    line: int | None
    message: str
    evidence: str = ""
    # Full matched value, only used to build the baseline digest. Never
    # printed or serialised.
    secret: str = field(default="", repr=False)

    def as_dict(self) -> dict[str, object]:
        return {
            "severity": self.severity,
            "rule": self.rule,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class Baseline:
    salt: bytes
    iterations: int
    entries: dict[str, dict[str, object]]


def _digest(finding: Finding, salt: bytes, iterations: int) -> str:
    """Slow salted digest of rule + path + the full value; only it is stored.

    A fast hash of a secret can be checked offline against a guess, so the work
    factor is raised on purpose and the salt is random per baseline file.
    """
    value = finding.secret or finding.evidence
    material = f"{finding.rule}\0{finding.path}\0{value}".encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", material, salt, iterations, dklen=16).hex()


def _mask(value: str) -> str:
    """Show enough of a secret to locate it, never the whole value."""
    value = value.strip()
    if value.startswith("-----BEGIN"):
        return "-----BEGIN … PRIVATE KEY-----"
    if len(value) <= 8:
        return value[:2] + "…"
    return f"{value[:4]}…{value[-2:]}"


def _entropy(value: str) -> float:
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * log2(count / length) for count in counts.values())


def _looks_like_secret(value: str) -> bool:
    value = value.strip()
    if PLACEHOLDER.search(value) or NON_SECRET_VALUE.match(value):
        return False
    if len(value) < 8 or len(set(value)) <= 3 or any(char.isspace() for char in value):
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", value):  # an env var name, not a value
        return False
    has_upper = any(char.isupper() for char in value)
    has_lower = any(char.islower() for char in value)
    has_digit = any(char.isdigit() for char in value)
    if not has_digit and not (has_upper and has_lower):
        return False
    return _entropy(value) >= MIN_ENTROPY


def _read_text(path: Path) -> str | None:
    """Return UTF-8 text, or None for binary, empty and oversized files."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for name in sorted(filenames):
            if name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
                continue
            yield Path(dirpath) / name


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError:
        return None


def _git_bytes(root: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    except OSError:
        return None


def _tracked_files(root: Path) -> set[str]:
    proc = _git(root, "ls-files", "-z")
    if proc is None or proc.returncode != 0:
        return set()
    return {item for item in proc.stdout.split("\0") if item}


def _repo_root(root: Path) -> Path | None:
    proc = _git(root, "rev-parse", "--show-toplevel")
    if proc is None or proc.returncode != 0:
        return None
    output = proc.stdout.strip()
    return Path(output) if output else None


def _staged_paths(repo: Path) -> list[str]:
    proc = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    if proc is None or proc.returncode != 0:
        return []
    return [item for item in proc.stdout.split("\0") if item]


def _staged_text(repo: Path, rel: str) -> str | None:
    """Read the staged version from the index, not the working tree."""
    proc = _git_bytes(repo, "show", f":{rel}")
    if proc is None or proc.returncode != 0:
        return None
    data = proc.stdout
    if len(data) > MAX_BYTES or b"\0" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def _file_name_findings(name: str, rel: str, committed: set[str]) -> list[Finding]:
    results = []
    for pattern, severity, message in SENSITIVE_FILES:
        if not pattern.search(name):
            continue
        if rel in committed:
            results.append(
                Finding(
                    "critical",
                    "tracked-sensitive-file",
                    rel,
                    None,
                    f"{message}, committed to git",
                )
            )
        else:
            results.append(Finding(severity, "sensitive-file", rel, None, message))
    return results


def _text_findings(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    skip_patterns = bool(DOC_PATH.search(rel))
    allow_generic = not GENERIC_SKIP_PATH.search(rel)
    debug_relevant = bool(DEBUG_ONLY_PATH.search(rel))

    for number, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LINE:
            continue
        secret_hit = False
        for severity, rule, message, pattern in SECRET_RULES:
            match = pattern.search(line)
            if not match or match.group(0) in KNOWN_EXAMPLES:
                continue
            secret_hit = True
            findings.append(
                Finding(
                    severity,
                    rule,
                    rel,
                    number,
                    message,
                    _mask(match.group(0)),
                    match.group(0),
                )
            )
        if not skip_patterns:
            for severity, rule, message, pattern in PATTERN_RULES:
                if rule == "debug-on" and not debug_relevant:
                    continue
                match = pattern.search(line)
                if match:
                    findings.append(
                        Finding(
                            severity,
                            rule,
                            rel,
                            number,
                            message,
                            _mask(match.group(0)),
                            match.group(0),
                        )
                    )
        if allow_generic and not secret_hit:
            severity, rule, message, pattern = GENERIC_CREDENTIAL
            match = pattern.search(line)
            if match and _looks_like_secret(match.group(1)):
                findings.append(
                    Finding(
                        severity,
                        rule,
                        rel,
                        number,
                        message,
                        _mask(match.group(1)),
                        match.group(1),
                    )
                )
    return findings


def _ignored_by(name: str, entries: set[str]) -> bool:
    """Whether a .gitignore pattern covers a root-level name."""
    for pattern in entries:
        if pattern.startswith("!"):
            continue
        if fnmatchcase(name, pattern.rstrip("/")):
            return True
    return False


def _git_findings(root: Path, tracked: set[str]) -> list[Finding]:
    if not (root / ".git").exists() and not tracked:
        return []
    results: list[Finding] = []
    gitignore = root / ".gitignore"
    entries: set[str] = set()
    if gitignore.is_file():
        for line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                entries.add(line.lstrip("/"))
    else:
        results.append(
            Finding(
                "low",
                "no-gitignore",
                ".gitignore",
                None,
                "No .gitignore: local secrets and build output can be committed by accident",
            )
        )

    for candidate in (".env", ".env.local", ".env.development", ".env.production"):
        if not (root / candidate).is_file() or candidate in tracked:
            continue
        ignored = _ignored_by(candidate, entries)
        if not ignored:
            results.append(
                Finding(
                    "high",
                    "unignored-env-file",
                    candidate,
                    None,
                    "Secret file present and not ignored by git",
                )
            )
    return results


def _history_findings(root: Path, limit: int = HISTORY_COMMITS) -> list[Finding]:
    proc = _git(
        root,
        "log",
        "-p",
        "--all",
        "--no-color",
        "--no-ext-diff",
        "--unified=0",
        f"-n{limit}",
    )
    if proc is None or proc.returncode != 0:
        return []
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    commit = ""
    for line in proc.stdout.splitlines():
        if line.startswith("commit "):
            commit = line[len("commit ") :][:12]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        content = line[1:]
        for severity, rule, message, pattern in SECRET_RULES:
            match = pattern.search(content)
            if not match or match.group(0) in KNOWN_EXAMPLES:
                continue
            finding = Finding(
                severity,
                f"history:{rule}",
                commit,
                None,
                f"{message} in commit history",
                _mask(match.group(0)),
                match.group(0),
            )
            key = (rule, commit, finding.secret or finding.evidence)
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[object, ...]] = set()
    unique = []
    for finding in findings:
        key = (finding.rule, finding.path, finding.line, finding.secret or finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _sort(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings, key=lambda item: (RANK[item.severity], item.path, item.line or 0, item.rule)
    )


class StagedError(RuntimeError):
    """Raised when --staged is used outside a git repository."""


def _audit_staged(root: Path) -> tuple[list[Finding], dict[str, int]]:
    repo = _repo_root(root)
    if repo is None:
        raise StagedError(f"Not a git repository: {root}")
    staged = _staged_paths(repo)
    committed = set(staged)
    findings: list[Finding] = []
    files = 0
    skipped = 0
    for rel in staged:
        findings.extend(_file_name_findings(PurePosixPath(rel).name, rel, committed))
        text = _staged_text(repo, rel)
        if text is None:
            skipped += 1
            continue
        files += 1
        findings.extend(_text_findings(rel, text))
    return _sort(_dedupe(findings)), {
        "files": files,
        "skipped": skipped,
        "tracked": 0,
        "mode": "staged",
    }


def audit(
    root: Path, *, history: bool = False, staged: bool = False
) -> tuple[list[Finding], dict[str, int]]:
    if staged:
        return _audit_staged(root)
    findings: list[Finding] = []
    files = 0
    skipped = 0
    tracked = _tracked_files(root)
    for path in _iter_files(root):
        rel = path.relative_to(root).as_posix()
        text = _read_text(path)
        if text is None:
            skipped += 1
            continue
        files += 1
        findings.extend(_file_name_findings(path.name, rel, tracked))
        findings.extend(_text_findings(rel, text))
    findings.extend(_git_findings(root, tracked))
    if history:
        findings.extend(_history_findings(root))
    unique = _sort(_dedupe(findings))
    return unique, {
        "files": files,
        "skipped": skipped,
        "tracked": len(tracked),
        "mode": "repo",
    }


def load_baseline(path: Path) -> Baseline:
    """Parse a baseline, rejecting anything a hand edit could abuse.

    The iteration count bounds matter: an edited file claiming 10**12 rounds
    would otherwise stall a pre-commit hook or a CI job computing digests.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(f"Could not read baseline {path}: {error}") from error
    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise SystemExit(
            f"Unsupported baseline {path}: version must be {BASELINE_VERSION}. "
            "Regenerate it with --write-baseline."
        )
    kdf = data.get("kdf")
    entries = data.get("entries")
    if (
        not isinstance(kdf, dict)
        or kdf.get("name") != KDF_NAME
        or not isinstance(entries, list)
    ):
        raise SystemExit(f"Invalid baseline: malformed kdf or entries in {path}")

    iterations = kdf.get("iterations")
    if (
        not isinstance(iterations, int)
        or isinstance(iterations, bool)
        or not KDF_MIN_ITERATIONS <= iterations <= KDF_MAX_ITERATIONS
    ):
        raise SystemExit(
            f"Invalid baseline {path}: iterations must be an integer between "
            f"{KDF_MIN_ITERATIONS} and {KDF_MAX_ITERATIONS}, not {iterations!r}"
        )

    salt_hex = kdf.get("salt")
    if not isinstance(salt_hex, str):
        raise SystemExit(f"Invalid baseline {path}: missing salt")
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError as error:
        raise SystemExit(f"Invalid baseline salt in {path}: {error}") from error
    if len(salt) != SALT_BYTES:
        raise SystemExit(
            f"Invalid baseline {path}: salt must be {SALT_BYTES} bytes, not {len(salt)}"
        )

    parsed: dict[str, dict[str, object]] = {}
    for index, entry in enumerate(entries):
        digest = entry.get("digest") if isinstance(entry, dict) else None
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{32}", digest):
            raise SystemExit(
                f"Invalid baseline {path}: entry {index} has no valid digest"
            )
        parsed[digest] = {
            "rule": entry.get("rule"),
            "path": entry.get("path"),
            "line": entry.get("line"),
            "message": entry.get("message"),
        }
    return Baseline(salt=salt, iterations=iterations, entries=parsed)


def _existing_baseline(path: Path) -> Baseline | None:
    if not path.is_file():
        return None
    try:
        return load_baseline(path)
    except SystemExit:
        return None


def save_baseline(path: Path, findings: list[Finding]) -> None:
    """Write the baseline, reusing the salt of an existing file.

    Keeping salt and iterations stable means a regenerated file has the same
    digest for an unchanged finding, so its diff (and the review gate) shows
    only entries that were really added or removed.
    """
    previous = _existing_baseline(path)
    salt = previous.salt if previous else os.urandom(SALT_BYTES)
    iterations = previous.iterations if previous else KDF_ITERATIONS
    entries = [
        {
            "digest": _digest(item, salt, iterations),
            "rule": item.rule,
            "path": item.path,
            "line": item.line,
            "severity": item.severity,
            "message": item.message,
        }
        for item in findings
    ]
    entries.sort(key=lambda entry: (entry["path"], entry["rule"], entry["digest"]))
    payload = {
        "version": BASELINE_VERSION,
        "kdf": {
            "name": KDF_NAME,
            "iterations": iterations,
            "salt": salt.hex(),
        },
        "entries": entries,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _format_baseline_entry(entry: dict[str, object]) -> str:
    where = str(entry.get("path") or "?")
    if entry.get("line"):
        where += f":{entry['line']}"
    message = str(entry.get("message") or "")
    return f"{str(entry.get('rule') or '?'):<22} {where:<38} {message}".rstrip()


def compare_baselines(
    old: Baseline, new: Baseline
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Entries added and removed between two baselines with the same salt."""
    added = [new.entries[digest] for digest in new.entries.keys() - old.entries.keys()]
    removed = [old.entries[digest] for digest in old.entries.keys() - new.entries.keys()]
    order = lambda entry: (str(entry.get("path")), str(entry.get("rule")))
    return sorted(added, key=order), sorted(removed, key=order)


def report(
    findings: list[Finding],
    stats: dict[str, int],
    root: Path,
    baseline: dict[str, object] | None = None,
) -> str:
    lines = [f"Repo: {root}"]
    if stats["mode"] == "staged":
        lines.append(
            f"Staged for commit: {stats['files']} file(s) "
            f"(skipped {stats['skipped']} binary or oversized)"
        )
    else:
        lines.append(
            f"Files scanned: {stats['files']} "
            f"(skipped {stats['skipped']} binary or oversized)"
        )
    if stats.get("tracked"):
        lines.append(f"Files tracked by git: {stats['tracked']}")
    suppressed = int(baseline["suppressed"]) if baseline else 0
    stale = int(baseline["stale"]) if baseline else 0
    if suppressed or stale:
        lines.append(f"Baseline: {suppressed} suppressed, {stale} stale")

    if not findings:
        lines.append("")
        lines.append(
            "No new findings. Nothing to fix." if suppressed else "No findings. Nothing to fix."
        )
        return "\n".join(lines)

    for severity in SEVERITIES:
        group = [item for item in findings if item.severity == severity]
        if not group:
            continue
        lines.append("")
        lines.append(severity.upper())
        for item in group:
            where = f"{item.path}:{item.line}" if item.line else item.path
            detail = item.message
            if item.evidence:
                detail += f"  [{item.evidence}]"
            lines.append(f"  {where:<38} {item.rule:<22} {detail}")

    counts = {
        severity: sum(1 for item in findings if item.severity == severity)
        for severity in SEVERITIES
    }
    lines.append("")
    lines.append("Summary: " + ", ".join(f"{counts[name]} {name}" for name in SEVERITIES))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="repo-audit",
        description="Read-only scan of a repository for leaked secrets and risky settings.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=Path("."),
        help="Repository directory to scan (default: current directory).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--staged",
        action="store_true",
        help="Only scan files staged for commit, read from the git index (pre-commit hook).",
    )
    mode.add_argument(
        "--history",
        action="store_true",
        help=f"Also scan the last {HISTORY_COMMITS} commits of git history (slower).",
    )
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON.")
    parser.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "none"],
        default="high",
        help="Lowest severity that makes the exit code 1 (default: high).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help=f"Accepted findings to ignore (default: <path>/{BASELINE_NAME}).",
    )
    parser.add_argument(
        "--write-baseline",
        type=Path,
        nargs="?",
        const=False,
        metavar="FILE",
        help=(
            "Save the current findings as the accepted baseline and exit 0 "
            f"(default: <path>/{BASELINE_NAME})."
        ),
    )
    parser.add_argument(
        "--baseline-compare",
        type=Path,
        metavar="OLD",
        help=(
            "Exit 1 when the baseline adds entries compared to OLD "
            "(review gate for pull requests)."
        ),
    )
    args = parser.parse_args(argv)

    root = args.path.expanduser()
    if not root.is_dir():
        parser.exit(2, f"Not a directory: {root}\n")
    root = root.resolve()

    write_target: Path | None = None
    if args.write_baseline is not None:
        write_target = Path(args.write_baseline) if args.write_baseline else root / BASELINE_NAME
    if write_target is not None and (args.staged or args.history):
        parser.exit(2, "--write-baseline only works on a working-tree scan\n")
    if write_target is not None and args.baseline_compare is not None:
        parser.exit(2, "--write-baseline cannot be combined with --baseline-compare\n")

    if args.baseline_compare is not None:
        new_path = args.baseline if args.baseline is not None else root / BASELINE_NAME
        if not new_path.is_file():
            # A missing baseline suppresses nothing, so it cannot be a bypass.
            print(f"No baseline at {new_path}: nothing is suppressed.")
            return 0
        new = load_baseline(new_path)
        try:
            old = load_baseline(args.baseline_compare)
        except SystemExit as error:
            print(f"note: {error}", file=sys.stderr)
            print("note: comparing against an empty baseline", file=sys.stderr)
            old = Baseline(salt=b"", iterations=0, entries={})
        if old.salt and old.salt != new.salt:
            print(
                "note: the baseline salt changed, so every entry looks new. "
                "Regenerate the committed file instead of deleting it.",
                file=sys.stderr,
            )
        added, removed = compare_baselines(old, new)
        print(f"Baseline: {len(added)} added, {len(removed)} removed")
        for entry in added:
            print(f"  + {_format_baseline_entry(entry)}")
        for entry in removed:
            print(f"  - {_format_baseline_entry(entry)}")
        if added:
            print(
                "\nThis change suppresses findings. Get it reviewed, then re-run "
                "with the baseline-approved label."
            )
            return 1
        return 0

    try:
        if write_target is not None:
            findings, _ = audit(root)
            try:
                save_baseline(write_target, findings)
            except OSError as error:
                parser.exit(2, f"Could not write baseline: {error}\n")
            print(f"Wrote {len(findings)} accepted finding(s) to {write_target}")
            return 0
        findings, stats = audit(root, history=args.history, staged=args.staged)
    except StagedError as error:
        parser.exit(2, f"{error}\n")

    baseline_path = args.baseline if args.baseline is not None else root / BASELINE_NAME
    baseline_info: dict[str, object] = {"suppressed": 0, "stale": 0, "file": None}
    baseline: Baseline | None = None
    if baseline_path.is_file():
        baseline = load_baseline(baseline_path)
        baseline_info["file"] = str(baseline_path)
    elif args.baseline is not None:
        print(f"warning: baseline not found: {baseline_path}", file=sys.stderr)

    if baseline is not None:
        kept: list[Finding] = []
        present: set[str] = set()
        suppressed = 0
        for item in findings:
            digest = _digest(item, baseline.salt, baseline.iterations)
            present.add(digest)
            if digest in baseline.entries:
                suppressed += 1
            else:
                kept.append(item)
        baseline_info["suppressed"] = suppressed
        baseline_info["stale"] = len(set(baseline.entries) - present)
        findings = kept

    if args.json:
        print(
            json.dumps(
                {
                    "repo": str(root),
                    "mode": stats["mode"],
                    "stats": stats,
                    "baseline": baseline_info,
                    "findings": [item.as_dict() for item in findings],
                },
                indent=2,
            )
        )
    else:
        print(report(findings, stats, root, baseline_info))

    if args.fail_on == "none":
        return 0
    threshold = RANK[args.fail_on]
    return 1 if any(RANK[item.severity] <= threshold for item in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
