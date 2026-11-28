# Repository security audit

A read-only Python script that flags leaked credentials, sensitive files and
risky settings before they reach a commit. It needs no packages, account or
network access: Python 3.10 or newer is enough.

## Run

```sh
python3 main.py .                    # whole working tree
python3 main.py . --staged           # only what is staged for commit
python3 main.py . --history          # last 200 commits as well
python3 main.py . --json             # machine-readable output
python3 main.py . --fail-on medium   # stricter gate for CI
python3 main.py . --baseline-compare old.json  # review gate: fail on new entries
python3 main.py --help
```

On Windows, use `py -3` in place of `python3` if needed.

## Use as a git pre-commit hook

```sh
git config core.hooksPath hooks
```

One command per clone: `core.hooksPath` is local configuration, not something
the repository can carry, so a fresh clone or a new machine needs it once. From
then on Git runs `hooks/pre-commit` straight from the repository, with no copy
into `.git/hooks` and no `chmod`, because the file is stored executable.

To skip the hook for a single commit:

```sh
git commit --no-verify -m "message"
```

That skip is local only: the audit still runs on the pull request and on every
push to `main`, so a commit that bypassed the hook does not get past CI. Reach
for it when a commit is genuinely clean but noisy for the scanner, or when the
machine has no Python.

`--staged` lists the files in the git index and reads their content with
`git show :path`, so the hook checks exactly what the commit will contain and
blocks a secret before it is written to history. When nothing is staged it
reports zero files and exits 0.

## Baseline: accept what is already there

```sh
python3 main.py . --write-baseline     # writes <repo>/.audit-baseline.json
```

Later runs load `.audit-baseline.json` automatically (or `--baseline FILE`) and
report only *new* findings, so an existing repository can adopt the check
without a mass cleanup first. Each entry stores a PBKDF2 digest (600k
iterations, random salt per file) of rule + path + the full value, and neither
the secret nor any character of it, so moving code keeps entries valid while a
different secret is still reported. The work factor is deliberate: someone
holding the file can still confirm a *guess*, but each attempt costs ~0.1 s
instead of microseconds. Commit the baseline file and delete entries as you fix
them: the summary shows how many entries are stale.

The file is validated on load — version, KDF name, iteration count between
100k and 1M, a 16-byte salt and 32-hex digests — so a hand-edited file is
rejected with a clear error instead of stalling a hook or a CI job.

Regenerating reuses the salt and iteration count of the existing file, so an
unchanged finding keeps the same digest and the diff shows only what really
changed. That is what makes the review gate below possible.

## GitHub Actions

`.github/workflows/security-audit.yml` runs the unit tests, the working-tree
audit on every pull request and the history audit on pushes to `main`. The job
fails when a finding at or above `--fail-on` (default `high`) exists. Add
`--fail-on medium` if you want the stricter gate.

### Baseline changes need review

A baseline that anyone can edit is a way around the scanner, so the workflow
compares the pull request's baseline with the one on the base branch
(`--baseline-compare`). Removing entries — fixing findings and shrinking the
file — passes. Adding entries fails the `Baseline changes need review` step
unless someone with write access applies the `baseline-approved` label, which
is the review. The comparison is semantic (digests with a stable salt), so
reformatting the JSON or moving code does not trip it.

The step itself lives in `.github/workflows/`, so deleting it would disable the
gate. `.github/CODEOWNERS` puts that directory — and the baseline and itself —
under a code owner; the next section explains the branch setting that makes
that binding.

## Branch protection (required for the review gate)

CODEOWNERS on its own changes nothing: GitHub enforces it only when the branch
requires code owner reviews. On `main` (Settings → Branches, or Settings →
Rules → Rulesets):

- Require a pull request before merging, with at least one approval.
- Dismiss stale approvals when new commits are pushed.
- Enable **Require review from Code Owners**; this is what makes
  `.github/CODEOWNERS` binding.
- Require status checks to pass, and select the `Secrets and risky settings`
  check (the audit job). Run the workflow once so the name appears in the list.
- Restrict who can push to `main`, or block direct pushes entirely.
- Include administrators, or an admin can still merge without review.

With those settings a pull request cannot grow the baseline, weaken the
detection rules in `main.py`, edit the local hook, delete the review step or
touch CODEOWNERS without an approval from the owner listed in
`.github/CODEOWNERS`. The owner is `@noahv10fox-byte`; if the repository moves
to a team, replace that handle everywhere in the file, because GitHub ignores
rules whose owner does not exist and only reports it on the CODEOWNERS page.
The unit tests fail if the placeholder `@your-org/security-team` ever comes
back, so an inert protection cannot ship unnoticed.

Because a syntactically valid owner can still be a nonexistent account, the
workflow runs `tools/check_codeowners.py` on the checked-out file — so a pull
request is validated with its own CODEOWNERS, including one coming from a fork,
never with the default branch's copy. The script asks GitHub whether each
`@user` exists and has write access (`/users/{login}` and the collaborator
permission endpoint) and whether each `@org/team` is listed for the repository
with `push` permission. Unknown owners, teams without access and a missing file
fail the job instead of leaving the rule silently inert. It only needs the
metadata read that `GITHUB_TOKEN` already has, and it is tested locally against
a fake API (`tests/test_check_codeowners.py`).

## What it checks

- **Secrets**: private keys, AWS/GitHub/Google/Stripe/Slack/OpenAI tokens,
  JWTs, and hardcoded credential assignments.
- **Sensitive files**: `.env` (not `.env.example`), SSH private keys, cloud
  credentials JSON, key stores, `.netrc`, `.htpasswd`.
- **Git hygiene**: sensitive files committed or staged, or present but missing
  from `.gitignore`; a missing `.gitignore` itself.
- **Risky code**: disabled TLS verification, insecure curl flags,
  world-writable permissions, debug mode left on, unsafe pickle loading,
  wildcard CORS.
- **With `--history`**: secrets added in recent commits, reported by commit.

Evidence is masked, so full secret values are never printed.

## Fewer false positives

- An assignment is only reported when the value looks like a secret: length,
  mixed case or digits, and a minimum entropy. Placeholders (`your-api-key`,
  `${TOKEN}`, `changeme`), media types, URLs and file names are ignored.
- The hardcoded-credential rule is skipped inside `tests/`, `fixtures/`,
  `examples/`, `docs/` and similar paths, where fake values are expected.
  Exact token patterns still apply there.
- Debug-mode findings are limited to config-like files, and risky-pattern rules
  skip Markdown and other documentation.
- Well-known documentation keys (for example the AWS example key id) are
  ignored.

The checks are pattern-based: they catch common leaks quickly, but they do not
replace a dedicated scanner such as gitleaks or trufflehog.

## Check

```sh
python3 -m unittest discover -s tests -v
```

This is a terminal tool: run it with the commands above rather than starting a
web server or a browser preview.
