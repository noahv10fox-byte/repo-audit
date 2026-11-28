import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from main import audit

SCRIPT = Path(__file__).resolve().parents[1] / "main.py"
GIT = shutil.which("git")


def write(directory, name: str, text: str) -> Path:
    path = Path(directory) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def run_git(repo, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


class AuditTests(unittest.TestCase):
    def run_script(
        self, *args: str, timeout: float = 30
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def test_detects_secret_and_masks_evidence(self) -> None:
        key = "AKIA" + "Q" * 16
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "src/config.py", f'aws_key = "{key}"\n')
            findings, stats = audit(Path(directory))
        self.assertEqual(stats["files"], 1)
        self.assertEqual([item.rule for item in findings], ["aws-access-key"])
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].line, 1)
        self.assertNotIn(key, findings[0].evidence)
        self.assertTrue(findings[0].evidence.startswith("AKIA"))

    def test_clean_file_has_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "app.py", "def add(a, b):\n    return a + b\n")
            findings, _ = audit(Path(directory))
        self.assertEqual(findings, [])

    def test_env_is_flagged_but_example_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, ".env", "APP_NAME=demo\n")
            write(directory, ".env.example", "APP_NAME=\n")
            findings, _ = audit(Path(directory))
        self.assertEqual([item.path for item in findings], [".env"])

    def test_env_ignored_by_a_glob_is_not_reported_as_unignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, ".gitignore", ".env.*\n")
            write(directory, ".env.local", "APP_NAME=demo\n")
            findings, _ = audit(Path(directory))
        self.assertNotIn("unignored-env-file", [item.rule for item in findings])
        self.assertEqual(findings[0].rule, "sensitive-file")

    def test_weak_values_and_placeholders_are_not_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(
                directory,
                "app.py",
                'API_KEY = "your-api-key-here"\n'
                'PASSWORD = "changeme"\n'
                'SECRET = "abcdefghijklmnop"\n'
                'TOKEN = "application/json"\n'
                'API_TOKEN = "MY_ENV_VAR_NAME"\n'
                'KEY = "${SERVICE_KEY}"\n',
            )
            findings, _ = audit(Path(directory))
        self.assertEqual(findings, [])

    def test_real_looking_credential_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "app.py", 'API_KEY = "Zx9Qm2Lp7Vb4"\n')
            findings, _ = audit(Path(directory))
        self.assertEqual([item.rule for item in findings], ["hardcoded-credential"])
        self.assertEqual(findings[0].severity, "medium")

    def test_generic_rule_skips_test_and_doc_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "tests/fixture.py", 'API_KEY = "Zx9Qm2Lp7Vb4"\n')
            write(directory, "docs/setup.md", 'API_KEY = "Zx9Qm2Lp7Vb4"\n')
            findings, _ = audit(Path(directory))
        self.assertEqual(findings, [])

    def test_debug_flag_only_in_config_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "app/config.py", "DEBUG = True\n")
            write(directory, "src/worker.py", "DEBUG = True\n")
            findings, _ = audit(Path(directory))
        self.assertEqual([item.path for item in findings], ["app/config.py"])
        self.assertEqual(findings[0].rule, "debug-on")

    def test_risky_settings_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "client.py", "requests.get(url, " + "verify" + "=False)\n")
            findings, _ = audit(Path(directory))
        self.assertEqual([item.rule for item in findings], ["tls-verification-off"])

    def test_documented_example_key_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(
                directory,
                "notes.py",
                'key = "' + "AKIA" + "IOSFODNN7EXAMPLE" + '"\n',
            )
            findings, _ = audit(Path(directory))
        self.assertEqual(findings, [])

    @unittest.skipUnless(GIT, "git is not installed")
    def test_staged_reads_index_not_working_tree(self) -> None:
        secret = "token = " + '"ghp_' + "c" * 36 + '"'
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            run_git(repo, "init", "-q")
            write(directory, "app.py", "print('ok')\n")
            run_git(repo, "add", "app.py")
            write(directory, "app.py", secret + "\n")

            findings, stats = audit(repo, staged=True)
            self.assertEqual(findings, [])
            self.assertEqual(stats["mode"], "staged")

            write(directory, "leak.py", secret + "\n")
            run_git(repo, "add", "leak.py")
            findings, stats = audit(repo, staged=True)
        self.assertEqual([item.path for item in findings], ["leak.py"])
        self.assertEqual(stats["files"], 2)

    def test_staged_outside_git_repository_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_script(directory, "--staged")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Not a git repository", result.stderr)

    def test_baseline_suppresses_known_and_flags_new(self) -> None:
        first = "AKIA" + "Q" * 16
        second = "AKIA" + "Z" * 16
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "src/app.py", f'aws = "{first}"\n')
            baseline = Path(directory) / "baseline.json"
            written = self.run_script(directory, "--write-baseline", str(baseline))
            self.assertEqual(written.returncode, 0, written.stderr)
            self.assertIn("Wrote 1 accepted finding", written.stdout)

            clean = self.run_script(directory, "--json", "--baseline", str(baseline))
            self.assertEqual(clean.returncode, 0, clean.stderr)
            payload = json.loads(clean.stdout)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["baseline"]["suppressed"], 1)

            write(directory, "src/app.py", f'aws = "{first}"\nother = "{second}"\n')
            mixed = self.run_script(directory, "--json", "--baseline", str(baseline))
        self.assertEqual(mixed.returncode, 1, mixed.stderr)
        payload = json.loads(mixed.stdout)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["line"], 2)
        self.assertEqual(payload["baseline"]["suppressed"], 1)

    def test_baseline_digest_uses_full_value(self) -> None:
        # Masked evidence is identical ("AKIA…ZZ"); only the middle differs.
        first = "AKIA" + "Q" * 14 + "ZZ"
        second = "AKIA" + "R" * 14 + "ZZ"
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "src/app.py", f'aws = "{first}"\n')
            baseline = Path(directory) / "baseline.json"
            written = self.run_script(directory, "--write-baseline", str(baseline))
            self.assertEqual(written.returncode, 0, written.stderr)
            stored = json.loads(baseline.read_text(encoding="utf-8"))

            write(directory, "src/app.py", f'aws = "{second}"\n')
            result = self.run_script(directory, "--json", "--baseline", str(baseline))
        self.assertEqual(result.returncode, 1, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["evidence"], "AKIA\u2026ZZ")
        self.assertEqual(payload["baseline"]["suppressed"], 0)
        # Nothing recoverable is stored: no secret, no masked evidence.
        self.assertEqual(stored["version"], 2)
        self.assertEqual(stored["kdf"]["name"], "pbkdf2-sha256")
        self.assertEqual(stored["kdf"]["iterations"], 600_000)
        self.assertEqual(len(bytes.fromhex(stored["kdf"]["salt"])), 16)
        self.assertNotIn("evidence", stored["entries"][0])
        self.assertNotIn(first, json.dumps(stored))
        self.assertNotIn(second, json.dumps(stored))

    def test_invalid_baseline_is_rejected(self) -> None:
        key = "AKIA" + "Q" * 16
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "app.py", f'aws = "{key}"\n')
            baseline = Path(directory) / "baseline.json"
            written = self.run_script(directory, "--write-baseline", str(baseline))
            self.assertEqual(written.returncode, 0, written.stderr)
            good = json.loads(baseline.read_text(encoding="utf-8"))

            def variant(change) -> dict:
                data = json.loads(json.dumps(good))
                change(data)
                return data

            broken = {
                "huge iterations": variant(
                    lambda data: data["kdf"].update(iterations=10**12)
                ),
                "cheap iterations": variant(
                    lambda data: data["kdf"].update(iterations=1)
                ),
                "short salt": variant(lambda data: data["kdf"].update(salt="00")),
                "no digest": variant(lambda data: data["entries"][0].pop("digest")),
                "old version": variant(lambda data: data.update(version=1)),
            }
            for label, data in broken.items():
                with self.subTest(label):
                    baseline.write_text(json.dumps(data), encoding="utf-8")
                    # timeout=10 keeps a regression a failure, not a hung job.
                    result = self.run_script(
                        directory, "--baseline", str(baseline), timeout=10
                    )
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("baseline", result.stderr.lower())
                    self.assertEqual(result.stdout, "")

    def test_baseline_regeneration_keeps_digests_stable(self) -> None:
        first = "AKIA" + "D" * 16
        second = "AKIA" + "E" * 16
        with tempfile.TemporaryDirectory() as directory:
            baseline = Path(directory) / "baseline.json"
            write(directory, "src/app.py", f'a = "{first}"\n')
            self.assertEqual(
                self.run_script(directory, "--write-baseline", str(baseline)).returncode,
                0,
            )
            before = json.loads(baseline.read_text(encoding="utf-8"))

            write(directory, "src/app.py", f'a = "{first}"\nb = "{second}"\n')
            self.assertEqual(
                self.run_script(directory, "--write-baseline", str(baseline)).returncode,
                0,
            )
            after = json.loads(baseline.read_text(encoding="utf-8"))
        self.assertEqual(before["kdf"]["salt"], after["kdf"]["salt"])
        self.assertEqual(before["kdf"]["iterations"], after["kdf"]["iterations"])
        kept = {entry["digest"] for entry in after["entries"]}
        self.assertIn(before["entries"][0]["digest"], kept)

    def test_baseline_compare_gate(self) -> None:
        first, second, third = ("AKIA" + char * 16 for char in "DEF")
        with tempfile.TemporaryDirectory() as directory:
            # Default name, as the CI gate runs it.
            baseline = Path(directory) / ".audit-baseline.json"
            before = Path(directory) / "before.json"

            write(directory, "src/app.py", f'a = "{first}"\nb = "{second}"\n')
            self.assertEqual(
                self.run_script(directory, "--write-baseline", str(baseline)).returncode,
                0,
            )
            before.write_text(baseline.read_text(encoding="utf-8"), encoding="utf-8")

            # Cleaning up an accepted finding must pass without review.
            write(directory, "src/app.py", f'a = "{first}"\n')
            self.assertEqual(
                self.run_script(directory, "--write-baseline", str(baseline)).returncode,
                0,
            )
            shrunk = self.run_script(directory, "--baseline-compare", str(before))
            self.assertEqual(shrunk.returncode, 0, shrunk.stderr)
            self.assertIn("0 added, 1 removed", shrunk.stdout)

            # Accepting a new finding must fail until a reviewer labels it.
            write(
                directory,
                "src/app.py",
                f'a = "{first}"\nb = "{second}"\nc = "{third}"\n',
            )
            self.assertEqual(
                self.run_script(directory, "--write-baseline", str(baseline)).returncode,
                0,
            )
            grown = self.run_script(directory, "--baseline-compare", str(before))

            # Deleting the baseline suppresses nothing, so it is not a bypass.
            baseline.unlink()
            deleted = self.run_script(directory, "--baseline-compare", str(before))
        self.assertEqual(grown.returncode, 1, grown.stderr)
        self.assertIn("1 added, 0 removed", grown.stdout)
        self.assertIn("baseline-approved", grown.stdout)
        self.assertEqual(deleted.returncode, 0, deleted.stderr)
        self.assertIn("nothing is suppressed", deleted.stdout)

    @unittest.skipUnless(GIT, "git is not installed")
    def test_baseline_applies_to_staged_scan(self) -> None:
        first = "AKIA" + "N" * 16
        second = "AKIA" + "P" * 16
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            run_git(repo, "init", "-q")
            write(directory, "app.py", f'aws = "{first}"\n')
            run_git(repo, "add", "app.py")
            baseline = repo / "baseline.json"
            written = self.run_script(directory, "--write-baseline", str(baseline))
            self.assertEqual(written.returncode, 0, written.stderr)

            clean = self.run_script(
                directory, "--staged", "--json", "--baseline", str(baseline)
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)
            self.assertEqual(json.loads(clean.stdout)["baseline"]["suppressed"], 1)

            write(directory, "app.py", f'aws = "{first}"\nother = "{second}"\n')
            run_git(repo, "add", "app.py")
            mixed = self.run_script(
                directory, "--staged", "--json", "--baseline", str(baseline)
            )
        self.assertEqual(mixed.returncode, 1, mixed.stderr)
        payload = json.loads(mixed.stdout)
        self.assertEqual(payload["baseline"]["suppressed"], 1)
        self.assertEqual(len(payload["findings"]), 1)
        self.assertEqual(payload["findings"][0]["line"], 2)

    def test_write_baseline_defaults_to_the_repository_root(self) -> None:
        key = "AKIA" + "R" * 16
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "src/app.py", f'aws = "{key}"\n')
            result = self.run_script(directory, "--write-baseline")
            baseline = Path(directory) / ".audit-baseline.json"
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(baseline.is_file(), "writes <path>/.audit-baseline.json")
            self.assertEqual(len(json.loads(baseline.read_text(encoding="utf-8"))["entries"]), 1)

    def test_baseline_salt_and_digest_are_random(self) -> None:
        key = "AKIA" + "W" * 16
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "src/app.py", f'aws = "{key}"\n')
            first = Path(directory) / "a.json"
            second = Path(directory) / "b.json"
            for path in (first, second):
                result = self.run_script(directory, "--write-baseline", str(path))
                self.assertEqual(result.returncode, 0, result.stderr)
            one = json.loads(first.read_text(encoding="utf-8"))
            two = json.loads(second.read_text(encoding="utf-8"))
        self.assertNotEqual(one["kdf"]["salt"], two["kdf"]["salt"])
        self.assertNotEqual(one["entries"][0]["digest"], two["entries"][0]["digest"])

    @unittest.skipUnless(GIT, "git is not installed")
    def test_history_finds_secret_removed_from_working_tree(self) -> None:
        key = "AKIA" + "M" * 16
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            write(directory, ".gitignore", "__pycache__/\n")
            run_git(repo, "init", "-q")
            write(directory, "old.py", f'aws = "{key}"\n')
            run_git(repo, "add", "old.py")
            run_git(
                repo,
                "-c",
                "user.email=audit@example.com",
                "-c",
                "user.name=Audit",
                "commit",
                "-q",
                "-m",
                "add key",
            )
            write(directory, "old.py", "print('clean')\n")
            run_git(repo, "add", "old.py")
            run_git(
                repo,
                "-c",
                "user.email=audit@example.com",
                "-c",
                "user.name=Audit",
                "commit",
                "-q",
                "-m",
                "remove key",
            )

            tree = self.run_script(directory, "--json")
            history = self.run_script(directory, "--json", "--history")
        self.assertEqual(tree.returncode, 0, tree.stderr)
        self.assertEqual(json.loads(tree.stdout)["findings"], [])
        self.assertEqual(history.returncode, 1, history.stderr)
        payload = json.loads(history.stdout)
        self.assertIn(
            "history:aws-access-key", [item["rule"] for item in payload["findings"]]
        )
        self.assertNotIn(key, history.stdout)

    def test_json_output_and_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            write(directory, "leak.txt", 'token = "' + "ghp_" + "a" * 36 + '"\n')
            result = self.run_script(directory, "--json")
            clean = self.run_script(directory, "--json", "--fail-on", "none")
        self.assertEqual(result.returncode, 1, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["findings"][0]["rule"], "github-token")
        self.assertEqual(payload["stats"]["files"], 1)
        self.assertEqual(clean.returncode, 0)

    def test_missing_directory_and_help(self) -> None:
        self.assertEqual(self.run_script("does-not-exist").returncode, 2)
        help_result = self.run_script("--help")
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("--staged", help_result.stdout)
        self.assertIn("--baseline", help_result.stdout)


if __name__ == "__main__":
    unittest.main()
