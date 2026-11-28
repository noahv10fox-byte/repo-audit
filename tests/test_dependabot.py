"""Guards on the Dependabot config that keeps the SHA pins fresh."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".github" / "dependabot.yml"
ECOSYSTEM = "github-actions"


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip())


def update_entries(lines: list[str]) -> list[tuple[str, list[str]]]:
    """Return (header line, following lines) for every updates: entry."""
    entries: list[tuple[str, list[str]]] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if not line.strip().startswith("- package-ecosystem:"):
            index += 1
            continue
        base = indent_of(line)
        block: list[str] = []
        index += 1
        while index < len(lines):
            following = lines[index]
            if following.strip() and indent_of(following) <= base:
                break
            block.append(following)
            index += 1
        entries.append((line, block))
    return entries


class DependabotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(CONFIG.is_file(), f"missing {CONFIG}")
        self.lines = CONFIG.read_text(encoding="utf-8").splitlines()

    def action_entry(self) -> list[str]:
        for header, block in update_entries(self.lines):
            if ECOSYSTEM in header:
                return block
        self.fail(f"dependabot.yml has no {ECOSYSTEM} update entry")

    def test_version_and_directory(self) -> None:
        self.assertRegex("\n".join(self.lines), r"(?m)^version:\s*2\s*$")
        block = self.action_entry()
        self.assertTrue(
            any(re.fullmatch(r'\s*directory:\s*"/"', line) for line in block),
            "the github-actions entry must scan the repository root",
        )

    def test_open_pull_requests_limit(self) -> None:
        block = self.action_entry()
        limits = [
            int(match.group(1))
            for line in block
            if (match := re.fullmatch(r"\s*open-pull-requests-limit:\s*(\d+)", line))
        ]
        self.assertEqual(len(limits), 1, "expected exactly one open-pull-requests-limit")
        self.assertGreater(limits[0], 0, "the limit must allow at least one open PR")

    def test_actions_updates_are_grouped(self) -> None:
        block = self.action_entry()
        for index, line in enumerate(block):
            if line.strip() != "groups:":
                continue
            base = indent_of(line)
            section = []
            for following in block[index + 1 :]:
                if following.strip() and indent_of(following) <= base:
                    break
                section.append(following)
            patterns = [
                following.strip()[2:].strip().strip("\"'")
                for following in section
                if following.strip().startswith("- ")
            ]
            self.assertIn("*", patterns, "the group must match every action")
            return
        self.fail("dependabot.yml has no groups: section for the actions entry")


if __name__ == "__main__":
    unittest.main()
