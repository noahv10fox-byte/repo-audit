"""Guards on the security workflow itself."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "security-audit.yml"

CODEOWNERS_STEP = "CODEOWNERS owners exist and have access"
BASELINE_STEP = "Baseline changes need review"


def step_block(text: str, name: str) -> list[str] | None:
    """Return the lines of one step, found by its name and indentation."""
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != f"- name: {name}":
            continue
        indent = len(line) - len(line.lstrip())
        block = [line]
        for following in lines[index + 1 :]:
            stripped = following.strip()
            current = len(following) - len(following.lstrip())
            if stripped.startswith("- ") and current == indent:
                break
            if stripped and current < indent:
                break
            block.append(following)
        return block
    return None


def run_script(block: list[str]) -> str:
    """Extract the shell text of a step's run: key (block or inline)."""
    for index, line in enumerate(block):
        stripped = line.strip()
        if stripped.startswith("run: |"):
            indent = len(line) - len(line.lstrip())
            script = []
            for following in block[index + 1 :]:
                if following.strip() and len(following) - len(following.lstrip()) <= indent:
                    break
                script.append(following)
            return "\n".join(script)
        if stripped.startswith("run: "):
            return stripped[len("run: ") :]
    return ""


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(WORKFLOW.is_file(), f"missing {WORKFLOW}")
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_codeowners_step_validates_the_checkout(self) -> None:
        block = step_block(self.text, CODEOWNERS_STEP)
        self.assertIsNotNone(block, f"workflow has no step named {CODEOWNERS_STEP!r}")
        body = "\n".join(block or [])
        script = run_script(block or [])

        self.assertIn("tools/check_codeowners.py", script, "the step must run the checker")
        self.assertIn(
            ".github/CODEOWNERS",
            script,
            "the checker must receive the checkout's CODEOWNERS, not another copy",
        )
        for forbidden in ("gh api", "codeowners/errors", "github.base_ref", "origin/"):
            self.assertNotIn(
                forbidden,
                body,
                f"the step must not fall back to another branch ({forbidden!r})",
            )
        self.assertIn("GITHUB_TOKEN", body, "the checker needs the token to call the API")
        self.assertNotIn("if:", body, "the step must run on every event, fork PRs included")

    def test_baseline_step_keeps_refs_out_of_shell_text(self) -> None:
        block = step_block(self.text, BASELINE_STEP)
        self.assertIsNotNone(block, f"workflow has no step named {BASELINE_STEP!r}")
        body = "\n".join(block or [])
        script = run_script(block or [])

        self.assertIn("BASE_REF: ${{ github.base_ref }}", body)
        self.assertIn("origin/$BASE_REF", script)
        self.assertNotIn(
            "${{",
            script,
            "a branch name can contain $(...); interpolating it into the script "
            "text allows shell injection",
        )

    def test_actions_are_pinned_to_commit_shas(self) -> None:
        targets = []
        for line in self.text.splitlines():
            stripped = line.split("#", 1)[0].strip()
            if stripped.startswith("uses:"):
                targets.append(stripped[len("uses:") :].strip())
        self.assertTrue(targets, "workflow has no uses: steps")
        for target in targets:
            with self.subTest(target):
                self.assertRegex(
                    target,
                    r"^[^@\s]+@[0-9a-f]{40}$",
                    "pin the action to a full commit SHA so a moved tag cannot "
                    "run new code with this repository's token",
                )

    def test_push_filter_keeps_main_and_master(self) -> None:
        push = re.search(r"^  push:\s*$\n((?:^ {4}\S.*\n)+)", self.text, re.MULTILINE)
        self.assertIsNotNone(push, "workflow has no push trigger")
        block = push.group(1)

        names = re.findall(r"^\s*-\s*(\S+)\s*$", block, re.MULTILINE)
        if not names:
            flow = re.search(r"branches:\s*\[([^\]]*)\]", block)
            self.assertIsNotNone(flow, "push filter must list branches")
            names = [name.strip() for name in flow.group(1).split(",") if name.strip()]

        for branch in ("main", "master"):
            self.assertIn(branch, names, f"push filter must include {branch}")


if __name__ == "__main__":
    unittest.main()
