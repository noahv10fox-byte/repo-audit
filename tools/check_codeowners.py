"""Fail when a CODEOWNERS owner cannot review this repository.

Reads the file from the working tree, so a pull request is validated with its
own CODEOWNERS (a fork's copy included) instead of the default branch's. Owners
that do not exist, or that lack write access, make GitHub ignore the rule
silently, which is the failure this check exists to catch.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import codeowners

WRITE_ROLES = {"admin", "write", "maintain"}


@dataclass(frozen=True)
class Problem:
    line: int
    owner: str
    message: str


def _teams_by_slug_or_name(body: object) -> dict[str, dict[str, object]]:
    teams: dict[str, dict[str, object]] = {}
    if not isinstance(body, list):
        return teams
    for team in body:
        if not isinstance(team, dict):
            continue
        for key in ("slug", "name"):
            value = str(team.get(key) or "").lower()
            if value:
                teams.setdefault(value, team)
    return teams


def _has_push(team: dict[str, object]) -> bool:
    permissions = team.get("permissions")
    return isinstance(permissions, dict) and bool(permissions.get("push"))


def _user_problems(owner: str, line: int, repo: str, get) -> list[Problem]:
    login = owner[1:]
    status, _ = get(f"/users/{login}")
    if status == 404:
        return [Problem(line, owner, "is not a GitHub account")]
    if status != 200:
        return [Problem(line, owner, f"could not be checked (HTTP {status})")]

    status, body = get(f"/repos/{repo}/collaborators/{login}/permission")
    if status == 404:
        return [Problem(line, owner, "has no access to this repository")]
    if status != 200:
        return [Problem(line, owner, f"permissions are unreadable (HTTP {status})")]

    details = body if isinstance(body, dict) else {}
    permission = str(details.get("permission") or "")
    role = str(details.get("role_name") or "")
    if permission in WRITE_ROLES or role in WRITE_ROLES:
        return []
    return [Problem(line, owner, f"has '{permission or role or 'none'}' access, needs write")]


def check(text: str, repo: str, get) -> list[Problem]:
    """Return one problem per owner that cannot review the repository."""
    problems: list[Problem] = []
    teams: dict[str, dict[str, object]] | None = None
    teams_failure: int | None = None

    for owner, line in codeowners.owner_lines(text).items():
        if not codeowners.OWNER_PATTERN.fullmatch(owner):
            problems.append(Problem(line, owner, "is not @user or @org/team"))
            continue

        if "/" not in owner:
            problems.extend(_user_problems(owner, line, repo, get))
            continue

        if teams is None and teams_failure is None:
            status, body = get(f"/repos/{repo}/teams?per_page=100")
            if status == 200:
                teams = _teams_by_slug_or_name(body)
            else:
                teams_failure = status
        if teams_failure is not None:
            problems.append(
                Problem(line, owner, f"could not list repository teams (HTTP {teams_failure})")
            )
            continue

        team = (teams or {}).get(owner.split("/", 1)[1].lower())
        if team is None:
            problems.append(
                Problem(line, owner, "is a team with no access to this repository (or does not exist)")
            )
        elif not _has_push(team):
            problems.append(
                Problem(line, owner, f"has '{team.get('permission') or 'read'}' access, needs write")
            )
    return problems


def github_get(token: str, api_url: str):
    """Build a get(path) -> (status, body) function for the GitHub API."""

    def get(path: str) -> tuple[int, object]:
        request = urllib.request.Request(
            f"{api_url.rstrip('/')}{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "repo-audit-codeowners",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = response.read()
                return response.status, json.loads(payload) if payload else None
        except urllib.error.HTTPError as error:
            return error.code, None
        except (OSError, ValueError):
            return 0, None

    return get


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check that CODEOWNERS owners exist and have write access.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        type=Path,
        default=Path(".github/CODEOWNERS"),
        help="CODEOWNERS file to check (default: .github/CODEOWNERS).",
    )
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN", ""))
    args = parser.parse_args(argv)

    if not args.file.is_file():
        print(f"::error file={args.file}::missing CODEOWNERS", file=sys.stderr)
        return 1
    text = args.file.read_text(encoding="utf-8")
    found = codeowners.owner_lines(text)
    if not found:
        print(f"::error file={args.file}::CODEOWNERS lists no owners", file=sys.stderr)
        return 1
    if not args.repo or not args.token:
        print(
            "error: --repo and --token (or GITHUB_REPOSITORY and GITHUB_TOKEN) are required",
            file=sys.stderr,
        )
        return 2

    problems = check(text, args.repo, github_get(args.token, args.api_url))
    for problem in problems:
        print(
            f"::error file={args.file},line={problem.line}::"
            f"CODEOWNERS owner {problem.owner} {problem.message}",
            file=sys.stderr,
        )
    if problems:
        print(
            f"{len(problems)} owner problem(s): the rule is inert until they are fixed.",
            file=sys.stderr,
        )
        return 1
    print(f"All {len(found)} CODEOWNERS owner(s) can review this repository.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
