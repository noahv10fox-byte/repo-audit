"""Parser and matcher for CODEOWNERS files, implemented once.

Used by tools/check_codeowners.py (owner validation) and by the repository tests
that check the rules protecting the scanner, so the format lives in one place.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

OWNER_PATTERN = re.compile(
    r"^@[A-Za-z0-9][A-Za-z0-9-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?$"
)


@dataclass(frozen=True)
class Rule:
    pattern: str
    owners: tuple[str, ...]
    line: int


def parse(text: str) -> list[Rule]:
    """Parse CODEOWNERS text into rules, dropping comments and blank lines."""
    rules: list[Rule] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, *owners = line.split()
        rules.append(Rule(pattern=pattern, owners=tuple(owners), line=number))
    return rules


def owner_lines(text: str) -> dict[str, int]:
    """Map each owner to the first line it appears on."""
    found: dict[str, int] = {}
    for rule in parse(text):
        for owner in rule.owners:
            found.setdefault(owner, rule.line)
    return found


def _pattern_regex(pattern: str) -> str:
    """CODEOWNERS globs: * stops at /, ** crosses it, ? is one character."""
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern.startswith("**", index):
                parts.append(".*")
                index += 2
                continue
            parts.append("[^/]*")
        elif char == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(char))
        index += 1
    return "".join(parts)


def matches(pattern: str, target: str) -> bool:
    """Whether a CODEOWNERS pattern covers a repository-relative path."""
    anchored = pattern.startswith("/")
    body = pattern[1:] if anchored else pattern
    directory = body.endswith("/")
    body = body.rstrip("/")
    expression = _pattern_regex(body) + ("(?:/.*)?" if directory else "")
    candidates = [target]
    if not anchored:
        candidates += [
            target[index:].lstrip("/")
            for index, char in enumerate(target)
            if char == "/"
        ]
    return any(re.fullmatch(expression, candidate) for candidate in candidates)
