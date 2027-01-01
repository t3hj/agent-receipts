# Agent Receipts

[![CI](https://github.com/t3hj/agent-receipts/actions/workflows/ci.yml/badge.svg)](https://github.com/t3hj/agent-receipts/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

A tamper-evident proof ledger for coding-agent work.

In plain terms: after an agent (or a person) changes your code, you record what changed, which tests really ran, and what was not checked. Later, anyone can verify that record has not been quietly edited.

![Agent Receipts demo](docs/demo.gif)

Agent tools can change code fast. Maintainers still need to answer:
what exactly changed, what evidence was checked, what was *not*
verified, and who approved it? Agent Receipts records that as a
hash-chained local ledger you can commit alongside your code.

Deterministic. Local-first. No model calls, no cloud account, no
telemetry, nothing uploaded.

Status: early. The package is version 0.1.1 (alpha) and is not on
PyPI; the GitHub Action is published under the moving `v1` major tag.
Expect the receipt format to stay readable, but pin a version (below)
if you need a build that cannot change under you.

## Install

```bash
pip install "git+https://github.com/t3hj/agent-receipts.git@v0.1.1"
```

Or clone and run it in place — Python 3.10+, standard library only,
nothing else to install.

## Quick start

```bash
python -m agent_receipts init

python -m agent_receipts record \
  --title "Fix triple-captain scoring" \
  --run-test "python -m unittest discover -s tests" \
  --url "https://example.com/live-page" \
  --claim "Captain score now counts three times" \
  --unverified "Mobile layout" \
  --approver "Tehj"

python -m agent_receipts verify   # fails if history was rewritten
python -m agent_receipts summary  # Markdown block for a pull request
```

`--run-test` runs the command and records its real exit code, so a
failing build is recorded as failing. `--test "pytest=0"` records a
result you already have. `--url` is your assertion that you checked
that page yourself: the tool checks the URL is well-formed, records
it, and never fetches it, so it cannot confirm the page was live.

## Example output

```text
$ agent-receipts verify
OK: 1 receipt(s), chain intact
```

```markdown
### Receipt #0: Agent Receipts MVP

- Recorded: 2026-12-18T21:41:15.253486+00:00 by agent
- Head commit: `b0646f72810a`
- Test `python3 -m unittest discover -s tests`: passed
- Claim: Tampering breaks verification
- Not verified: PyPI packaging
- Approved by: Tehj Patel
- Receipt hash: `cc028182db7288d8…`
```

Full example: [examples/dogfood-summary.md](examples/dogfood-summary.md).

## What a receipt contains

- Timestamp, title, summary, actor and approver
- Git head commit and changed files
- Test commands with exit codes
- URLs the recorder says they checked — recorded as given, never fetched by this tool
- Claims made, and an explicit list of what was not verified
- SHA-256 hash chained to the previous receipt

Likely secrets and email addresses are redacted before writing.
Redaction is best effort, not a guarantee — a secret with no
recognisable label can slip through, so do not paste credentials
into a receipt in the first place. Recording also refuses to extend
a ledger that no longer verifies, so tampering cannot be buried
under fresh receipts.

## GitHub Action

```yaml
name: Receipts
on: [push, pull_request]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: t3hj/agent-receipts@v1
```

The checkout step is required: the ledger lives in your repository,
so commit `.agent-receipts/receipts.jsonl` or CI has nothing to
verify. The action needs no write permission. It verifies the chain
in CI and, when verification passes, adds the latest receipt summary
to the job summary. A tampered, malformed or empty ledger fails the
build — no receipts means no proof, so it never passes vacuously.
First run failing with "no receipts found" means exactly that: run
`init`, record a receipt, and commit the ledger before expecting CI
to pass. To catch deletion of the newest receipts, anchor the tail
with a head hash or count recorded somewhere else:

```yaml
- uses: t3hj/agent-receipts@v1
  with:
    expect-count: "12"
```

| Input | Default | What it does |
|---|---|---|
| `root` | `.` | Repository root containing `.agent-receipts/` |
| `expect-head` | *(none)* | Full head hash recorded elsewhere; catches deletion of the newest receipts |
| `expect-count` | *(none)* | Receipt count recorded elsewhere |

`v1` is a moving major tag, as is normal for Marketplace actions.
For an immutable build, pin the full commit SHA of a release instead
of `@v1`. Check the inputs above against the version you pin: an
input a pinned version does not know is only a warning in the log,
so an anchor can silently do nothing on an old pin.

### Outputs and exit codes

The Action defines no outputs. On success it writes the latest
receipt summary to the job summary; on failure the step fails and
the log names each problem. The command line uses the same idea:

| Exit code | Meaning |
|---|---|
| `0` | Done — for `verify`, the chain is intact |
| `1` | Verification failed (tampered, malformed or empty ledger, or an anchor mismatch) |
| `2` | Bad input or an unreadable ledger path — nothing was recorded or verified |

## Threat model

Receipts prove a record has not been altered since it was written and
that entries in the middle were not quietly removed or reordered.
Deleting the newest entries leaves a shorter ledger that is still
internally consistent, so anchor the head hash or count outside the
ledger (`verify --expect-head` / `--expect-count`) if that matters.
Receipts do not prove
the claims inside a receipt are true — that is what the recorded
tests, URLs and human approval are for. Anyone with write access can
start a fresh ledger; pair receipts with signed commits or branch
protection if you need stronger guarantees.

## What this is not

Not surveillance: receipts are opt-in and written by whoever runs the
command. Not an agent: it never edits code. Not a cloud service:
everything stays in `.agent-receipts/receipts.jsonl` in your repo.

## Development

```bash
python -m unittest discover -s tests -v
```

MIT licensed. Built by Tehj Patel.
