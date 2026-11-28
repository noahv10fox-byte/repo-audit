"""The hook only works if git can execute it and sh can read it."""

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOOK = "hooks/pre-commit"


def git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True)


class HookTests(unittest.TestCase):
    def setUp(self) -> None:
        probe = git("rev-parse", "--is-inside-work-tree")
        if probe.returncode != 0:
            self.skipTest("not a git checkout: file modes cannot be checked")

    def test_hook_is_executable(self) -> None:
        listing = git("ls-files", "-s", "--", HOOK).stdout.decode()
        self.assertRegex(
            listing,
            rf"(?m)^100755 [0-9a-f]{{40}} 0\t{re.escape(HOOK)}$",
            "store the hook as executable: git update-index --chmod=+x",
        )

    def test_hook_has_lf_endings(self) -> None:
        attrs = git("check-attr", "eol", "--", HOOK).stdout.decode()
        self.assertIn(f"{HOOK}: eol: lf", attrs, ".gitattributes must pin the hook to LF")

        blob = git("cat-file", "blob", f":{HOOK}")
        self.assertEqual(blob.returncode, 0, blob.stderr.decode())
        self.assertNotIn(b"\r\n", blob.stdout, "CRLF breaks the shebang under sh")
        self.assertTrue(blob.stdout.startswith(b"#!/bin/sh\n"))


if __name__ == "__main__":
    unittest.main()
