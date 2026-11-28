"""Guard the CODEOWNERS rules that protect the scanner itself."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from codeowners import OWNER_PATTERN, matches, owner_lines, parse  # noqa: E402

CODEOWNERS = ROOT / ".github" / "CODEOWNERS"

REQUIRED_PATHS = (
    ".audit-baseline.json",
    ".github/CODEOWNERS",
    ".github/workflows/security-audit.yml",
    "hooks/pre-commit",
    "main.py",
)

# Shipped as a placeholder: GitHub ignores rules whose owner does not exist, so
# leaving this in place makes every CODEOWNERS rule silently inert.
PLACEHOLDER_OWNERS = {"@your-org/security-team"}


class CodeownersTests(unittest.TestCase):
    def test_required_paths_are_covered(self) -> None:
        self.assertTrue(CODEOWNERS.is_file(), f"missing {CODEOWNERS}")
        rules = parse(CODEOWNERS.read_text(encoding="utf-8"))
        self.assertTrue(rules, "CODEOWNERS has no rules")

        for target in REQUIRED_PATHS:
            with self.subTest(target):
                covering = [rule.owners for rule in rules if matches(rule.pattern, target)]
                self.assertTrue(
                    covering,
                    f"{target} is not covered by any rule in .github/CODEOWNERS",
                )
                self.assertTrue(
                    all(covering), f"a rule covering {target} has no owner"
                )

    def test_owners_are_real(self) -> None:
        text = CODEOWNERS.read_text(encoding="utf-8")
        owner_list = sorted(owner_lines(text))
        self.assertTrue(owner_list, "CODEOWNERS has no owners")

        placeholders = sorted(set(owner_list) & PLACEHOLDER_OWNERS)
        self.assertFalse(
            placeholders,
            "CODEOWNERS still lists the placeholder owner "
            f"{', '.join(placeholders)}. GitHub ignores rules whose owner does "
            "not exist, so the protection is inert: put a real user or "
            "@org/team in .github/CODEOWNERS (see README 'Branch protection').",
        )

        invalid = [owner for owner in owner_list if not OWNER_PATTERN.fullmatch(owner)]
        self.assertEqual(
            invalid, [], f"owners GitHub cannot resolve (need @user or @org/team): {invalid}"
        )

    def test_parse_drops_comments_and_keeps_multiple_owners(self) -> None:
        rules = parse("# a comment\n\n/main.py @alice @bob  # inline\n")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].pattern, "/main.py")
        self.assertEqual(rules[0].owners, ("@alice", "@bob"))
        self.assertEqual(rules[0].line, 3)

    def test_matcher_knows_anchoring(self) -> None:
        # Guards the guard: an anchored rule must not cover subdirectories.
        self.assertTrue(matches("/main.py", "main.py"))
        self.assertFalse(matches("/main.py", "src/main.py"))
        self.assertTrue(matches("main.py", "src/main.py"))
        self.assertTrue(matches("/.github/workflows/", ".github/workflows/ci.yml"))
        self.assertFalse(matches("/.github/workflows/", "docs/ci.yml"))


if __name__ == "__main__":
    unittest.main()
