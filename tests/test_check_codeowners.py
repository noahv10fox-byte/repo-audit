import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import check_codeowners as cc  # noqa: E402

REPO = "acme/app"


def fake_api(responses: dict[str, tuple[int, object]]):
    calls: list[str] = []

    def get(path: str) -> tuple[int, object]:
        calls.append(path)
        for prefix, result in responses.items():
            if path.startswith(prefix):
                return result
        return 404, None

    get.calls = calls  # type: ignore[attr-defined]
    return get


class CheckTests(unittest.TestCase):
    def test_unknown_user_is_reported_once_at_its_first_line(self) -> None:
        api = fake_api({"/users/ghost": (404, None)})
        text = "* @ghost\n/main.py @ghost\n/.github/CODEOWNERS @ghost\n"
        problems = cc.check(text, REPO, api)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0].owner, "@ghost")
        self.assertEqual(problems[0].line, 1)
        self.assertIn("not a GitHub account", problems[0].message)

    def test_user_without_access_is_reported(self) -> None:
        api = fake_api(
            {
                "/users/alice": (200, {"login": "alice"}),
                f"/repos/{REPO}/collaborators/alice/permission": (404, None),
            }
        )
        problems = cc.check("* @alice\n", REPO, api)
        self.assertEqual(len(problems), 1)
        self.assertIn("no access", problems[0].message)

    def test_user_with_write_access_passes(self) -> None:
        api = fake_api(
            {
                "/users/alice": (200, {"login": "alice"}),
                f"/repos/{REPO}/collaborators/alice/permission": (
                    200,
                    {"permission": "write", "role_name": "write"},
                ),
            }
        )
        self.assertEqual(cc.check("* @alice\n", REPO, api), [])

    def test_team_without_access_is_reported(self) -> None:
        api = fake_api(
            {
                f"/repos/{REPO}/teams": (
                    200,
                    [
                        {
                            "slug": "other",
                            "name": "Other",
                            "permission": "push",
                            "permissions": {"push": True},
                        }
                    ],
                )
            }
        )
        problems = cc.check("* @acme/security\n", REPO, api)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0].owner, "@acme/security")
        self.assertIn("no access", problems[0].message)

    def test_team_with_read_only_access_is_reported(self) -> None:
        api = fake_api(
            {
                f"/repos/{REPO}/teams": (
                    200,
                    [
                        {
                            "slug": "security",
                            "name": "Security",
                            "permission": "pull",
                            "permissions": {"push": False, "pull": True},
                        }
                    ],
                )
            }
        )
        problems = cc.check("* @acme/security\n", REPO, api)
        self.assertEqual(len(problems), 1)
        self.assertIn("'pull' access, needs write", problems[0].message)

    def test_team_with_write_access_passes_and_is_fetched_once(self) -> None:
        api = fake_api(
            {
                f"/repos/{REPO}/teams": (
                    200,
                    [
                        {
                            "slug": "security",
                            "name": "Security",
                            "permission": "push",
                            "permissions": {"push": True},
                        }
                    ],
                )
            }
        )
        text = "/.audit-baseline.json @acme/security\n/main.py @acme/security\n"
        self.assertEqual(cc.check(text, REPO, api), [])
        self.assertEqual(api.calls.count(f"/repos/{REPO}/teams?per_page=100"), 1)

    def test_invalid_owner_syntax_is_reported(self) -> None:
        problems = cc.check("* main.py\n", REPO, fake_api({}))
        self.assertEqual(len(problems), 1)
        self.assertIn("is not @user or @org/team", problems[0].message)

    def test_missing_file_fails_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "CODEOWNERS"
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                code = cc.main([str(missing)])
        self.assertEqual(code, 1)
        self.assertIn("missing CODEOWNERS", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
