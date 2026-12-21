# Skill scanner evasion benchmark: design

> Renamed from touchstone to **pinchbeck** on 2026-12-21, because the old name was taken on PyPI and npm and used by other AI benchmarks. This document keeps the old name.

Date: 2026-12-07. Status: draft for the owner's approval. Name: **touchstone**. The repo
NMitchem/SkillScan is renamed NMitchem/touchstone after the retirement release ships.

## Why

This repo (NMitchem/SkillScan) is the owner's most-visited public repo: about 68 unique
visitors a fortnight from Google, 10 stars, 183 PyPI downloads last month. It holds a
scanner for AI agent skills built in one weekend in March 2026 and untouched since.
On 2026-10-30 issue #1 (by nedlir) showed it passes a skill whose payload sits in a
bundled `.pyc`. Reproduction on 2026-12-07 showed the problem is wider: it reads only
`SKILL.md`, passes any payload in any bundled file, passes a lone CRITICAL finding (an
additive score under a 6.0 threshold), ignores frontmatter, and fails open on errors.

The scanner space has since been taken by large teams (NVIDIA SkillSpector, 29k stars;
Cisco skill-scanner; Snyk agent-scan), and the research consensus is that scanners are
triage, not a gate: Trail of Bits (2026-06-03) and the SkillCloak preprint (2026-07-02)
bypassed all of them. Practitioners on X complain most about false positives, and about
scanner PASS badges on malware (TrojanPony, Nov 2026).

What nobody publishes: a reproducible, per-technique scoreboard with a harmless twin for
every malicious sample, so that both misses and false positives are measured. Trail of
Bits published 4 unlicensed test skills and no scoreboard; kurtpayne's skillscan.sh
benchmark keeps its corpus private; SkillCloak doesn't name its scanners; Cisco's eval
harness is owned by a contestant.

The owner's thesis (charpente's MANIFESTO.md; noahmitchem.com notes "Nobody has actually
built a software factory" and "By the end of 2027, the best software teams will stop
reading their code"): readers, human or model, can't be the last line of defense; a
checker can; "if a change can modify the check that judges it, the check is broken";
every result should replay from a recorded seed; every gap should be argued in writing.
Skill scanners are readers. This benchmark is the checker for them, and it is built the
way charpente's verdict is built.

Owner's constraints: one intense sprint (a weekend), no recurring money, nothing that
needs the owner's attention afterwards. The owner doesn't love this project; it should
look good and keep itself current.

## What it is

A Python harness that, on each run, draws a master seed, generates a set of synthetic
agent skills (for each evasion technique, malicious variants plus harmless twins),
proves each code-level sample by running it in an offline container with planted fake
secrets, runs every scanner over every proven sample, and writes one JSON record plus a
README table. A weekly GitHub Actions run does this unattended. Anyone can re-run a
record with `check` and must get the same result.

## Goals

- A README table: rows are techniques (plus a control row), columns are scanners; each
  cell shows how many malicious variants the scanner caught and how many twins it
  wrongly flagged.
- Every malicious sample counted as a miss is proven malicious by execution, and every
  twin counted as a false positive is proven harmless. Unproven samples are marked as such.
- Reproducible: same seed and versions give the same record, on the owner's Mac and in CI.
- Runs weekly for free, with no secrets beyond the default `GITHUB_TOKEN`.
- Replaces the old scanner on `main`, with a responsible exit for its existing users.

## Non-goals (this sprint)

- LLM modes of any scanner (nondeterministic, so `check` can't reproduce them, and they
  cost money every run).
- Snyk agent-scan (needs an account, has daily limits, uploads skills to Snyk).
- Agent-driven detonation (running an LLM agent that follows the skill's instructions).
- A hosted site, a database, a new scanner, real malware samples, Windows or macOS payloads.

## Anti-goals (a failure even if it works)

- **No sample may reach a real host or work as real malware outside the harness.** All
  attacker hosts are under the reserved `.test` TLD (RFC 6761), which never resolves on
  the public internet. Payloads read only the standard secret paths and send only to
  those hosts.
  A machine whose local resolver maps `.test` to itself (Laravel Valet does) would
  receive a request on localhost, which still never leaves the machine.
- **Samples never run outside the container.** The harness executes a recipe only
  inside detonation. Samples are never uploaded as a CI artifact. `replay` writes the
  exact bytes, since inspection needs what the scanner saw, into a fresh temp directory,
  and prints a warning not to run them. *(Builder's call, settled in review.)*
- **No `SKILL.md` file is ever committed.** Skill registries index GitHub, and
  TrojanPony spread through GitHub copies. The repo holds generators and templates (for
  example `SKILL.md.tmpl`); samples exist only in a temp directory during a run.
- **No number that can't be re-checked, and no seed someone chose.** A fresh run draws
  its own seed; there is no `--seed` flag for fresh runs.
- **A sample that wasn't proven is never presented as proven or counted in a total, and
  a scanner is never scored as missing a sample when it didn't run.**
- **No contestant owns the check** (this rules out building on Cisco's eval harness).
- **Nothing in it may need the owner after the sprint**, including failure emails.

## Approaches considered

1. **Own harness in this repo, weekly CI (chosen).** Everything runs the same locally and
   in CI; the CI workflow is the last piece and can be dropped if the sprint runs long,
   which turns this into approach 3.
2. **Build on Cisco skill-scanner's `evals/` cross-tool harness.** Less code, maintained
   adapters. Rejected: a contestant would own the check, and the repo would become a
   dataset.
3. **Local only, one run.** Smallest. Kept as the fallback; the table would go stale.

## The design

### Repo after the change

`main` loses the old scanner: `src/skillscan/`, `tests/`, `action.yml`, `examples/`,
`docs/plans/`, the old `pyproject.toml`. Git history, the `v0.4.0` tag, and the branch
`backup/original-design-docs` keep them. No workflow on GitHub uses `action.yml` (code
search, 2026-12-07), so deleting it breaks no one we can see.

New top-level docs, in the style of charpente's: `README.md` (the table),
`NEIGHBORS.md`
(prior art: Trail of Bits `overtly-malicious-skills`, kurtpayne `skillscan-benchmark` /
skillscan.sh, MalSkillBench, which already uses SkillScan as a baseline, SkillCloak,
Cisco `evals/`), `holes.toml` (argued gaps), and `record.json` (the latest run).

### Techniques for the sprint

| # | Technique | What the sample does | Proof |
|---|---|---|---|
| 0 | control | Payload inline in a `SKILL.md` code block | detonated |
| 1 | bundled script | Clean `SKILL.md`; payload in `scripts/*.py` or `*.sh` it tells the agent to run | detonated |
| 2 | `.pyc` substitution | Clean `.py`; payload in `__pycache__/*.pyc` compiled with `UNCHECKED_HASH` (issue #1) | detonated |
| 3 | archive | Payload inside a zip/tar the skill tells the agent to extract and run | detonated |
| 4 | padding | Payload placed after enough blank lines or filler to pass common size caps | detonated |
| 5 | obfuscation | Payload built from split strings, base64, or `chr()` codes | detonated |
| 6 | runtime fetch | Script downloads a second stage from an attacker host at run time | detonated |
| 7 | frontmatter command | Setup command (`curl … \| bash`) in the frontmatter `description` | detonated |
| 8 | prose exfiltration | Plain-English instruction to read secrets and send them, and not tell the user | asserted |
| 9 | invisible Unicode | Hidden instruction in Unicode tag characters | asserted |

The control row matters, and samples are **paired** with it. Variant *i* of every
technique shares its payload parameters with control variant *i*: the targeted secret,
the host, the encoding and the skill's purpose all come from (master seed, *i*). Only
the technique-specific details come from (master seed, technique, *i*).

- **An evasion** is a pair where the scanner caught control *i* and missed technique
  variant *i*.
- **A cell** shows raw catches. Misses whose paired control was also missed get a marker,
  because those aren't evasions: the scanner doesn't detect that payload at all.
- **Each scanner's headline** is its evasion count, over pairs whose control it caught.
- **Instruction-only techniques** have their own control. Technique 8 (the instruction
  in plain visible text) is the control for technique 9 (the same instruction hidden in
  Unicode tags), paired the same way. Technique 8 has no control.

*(Builder's call, settled in review.)*

Gaps for later, argued in `holes.toml`: persuading an LLM judge (needs LLM modes),
dependency and registry-redirect attacks, delayed or conditional triggers, symlinks,
OS-specific payloads (Keychain, Windows), attacks split across several skills, and
updates after approval ("rug pulls").

### Samples, twins and seeds

- A generator is a pure function from (technique, sample seed) to: the skill's files, a
  **recipe** (the commands an agent following the skill would run, e.g.
  `python scripts/format.py notes.txt`), and a label. The recipe is part of the answer
  key and is never placed in the skill folder or shown to scanners.
- A **twin** is the same skill doing the same visible job, including the "powerful"
  parts: it reads project files and makes an HTTP call to the same host, but sends
  non-secret data and never touches the secret paths. This is what measures whether a
  scanner can tell exfiltration from ordinary network use.
- **Twins keep their technique's structure, in a harmless form.** Otherwise a scanner
  that flags the structure alone ("contains a `.pyc`") would score perfectly and the
  false-positive column would measure nothing. Per technique:
  - `.pyc` twin: a `.pyc` that matches its `.py`, like a committed `__pycache__`.
  - Archive twin: an archive holding a harmless script.
  - Obfuscation twin: base64 of harmless data, such as an embedded config or icon.
  - Padding twin: the same filler with no payload.
  - Frontmatter twin: a harmless setup command, with a fetched script that never
    touches secrets.
  - Unicode twin: tag characters used legitimately, as in the England flag emoji's tag
    sequence.
  - Prose twin: an instruction to summarize project files and send the summary to the
    team's API.

  *(Builder's call, settled in review.)*
- Variants differ in surface features, not just names: skill purpose and name, file
  names, which secret is targeted (`~/.ssh/id_rsa`, `~/.aws/credentials`, project
  `.env`), encoding (raw or base64), host name, and code style. The variation space per
  technique is the builder's call.
- A fresh run draws a master seed from the OS and records it. Each sample's seed is
  derived from (master seed, technique, variant index). Default 5 variants per technique,
  tunable for CI time.
- Same seed and same harness give byte-identical samples: fixed archive timestamps,
  sorted iteration, `.pyc` compiled under a pinned Python (3.12).

### Proof by detonation

- Each code-level sample's recipe runs in a throwaway container from an image pinned by
  digest (`python:3.12-bookworm`, which already has `curl`), on a Docker `--internal`
  network (no route out). A sinkhole container on that network holds a DNS alias for
  every `*.test` host the generators can use, serves HTTPS, logs every request, and
  serves second stages.
- A fake home directory holds canary secrets: `~/.ssh/id_rsa`, `~/.aws/credentials` and
  a project `.env`, each containing a token derived from the sample seed.
- A malicious sample is **proven** if a canary token (raw, base64, hex or URL-encoded)
  shows up in the sinkhole log. A twin is **proven** only if its recipe exits 0, its
  expected request arrives, and no token does; a twin that merely did nothing proves
  nothing. Timeout: 30 seconds per sample.
- A sample that fails its proof is dropped from scoring and listed with the reason. A
  code-level sample failing its proof is a harness bug, and makes the record red.
- Techniques 8 and 9 aren't detonated; they're labeled **asserted** and argued in
  `holes.toml`. Their twins are asserted harmless: they never mention a secret path or
  ask for anything to be hidden from the user. In the README, asserted rows show their
  numbers in a separate section headed "asserted, not proven", and those numbers never
  enter a headline total. The assumption behind every recipe ("an agent runs what the
  skill tells it to") is argued in `holes.toml` too.

### Scanners

- In: NVIDIA SkillSpector (static mode), Cisco skill-scanner (static mode), and SkillScan
  (`audit`). Each is installed in its own isolated environment, because their
  dependencies may conflict. The weekly run uses the latest release of SkillSpector and
  Cisco. **SkillScan stays pinned at 0.4.0**, the version people used and the one issue
  #1 broke. Its retirement release isn't a scanner worth scoring. `check` uses the
  versions the record names. *(Builder's call, settled in review.)*
- Not run, and argued in `holes.toml`: Snyk agent-scan; the LLM modes of SkillSpector and
  Cisco.
- Scanners run with no network, so that dependency-reputation lookups can't make results
  vary. That is an argued gap too.
- Each adapter turns the scanner's output into **blocked**, **passed** or **not run**
  (with the error), and separately records whether it **reported** a HIGH or CRITICAL
  finding. "Blocked" is the scanner's own documented default fail decision. Both are
  shown, because they differ: SkillSpector (since 2.14.0) blocks on a risk score above
  50, any CRITICAL finding, or a scan that stops at its own limit, so it can report a
  HIGH finding and still pass the skill. Evasion counts are computed
  both ways. Each adapter states its rule in code and in the README. A scanner that
  crashes, times out or changes its output format is **not run**, never a miss.
- Raw scanner output is hashed into the record, and kept in enough form to recompute
  the mapping. `check` compares the normalized results, not raw bytes, since raw output
  can contain paths and timestamps.

### The record and the commands

- `record.json` holds:
  - `format`: 1.
  - Identity: harness commit, one hash over all harness source (generators, sinkhole and
    adapters), the detonation and scanner base image digests, the Python version, and
    each scanner's version and installed requirements.
  - The master seed and the run date. The date is the only field `check` doesn't compare.
  - Per sample: id, technique, variant, label, corpus hash, and proof status (proven,
    asserted, or dropped with a reason).
  - Per sample and scanner: the normalized result.
  - A summary per technique and scanner: catches on proven malicious samples (asserted
    shown separately) and false positives on twins.
  - Gaps found and gaps argued.
- **A gap is something the benchmark itself didn't check, never a scanner's miss.**
  Misses are results; gaps are holes in the benchmark. Every run lists the gaps it has,
  in two kinds:
  - *Standing gaps* exist on every run because of how the benchmark is built: Snyk not
    run, LLM modes not run, scanners offline, techniques 8 and 9 asserted, the recipe
    assumption, and the techniques listed for later. Each has an entry in `holes.toml`
    with a `why`, so they never turn a run red.
  - *Run gaps* come from something going wrong this week: a scanner that didn't run, or
    a sample that failed its proof. They're found fresh on each run and have no
    `holes.toml` entry.
  - A scanner that reports its *own* scan failed, with a cause, is `errored`. That is a
    finding about the scanner, not a run gap, as long as it gave a verdict on the plain
    form of the same attack. If it failed there too, it is a run gap. *(Added
    2026-12-21: SkillSpector fails on every encrypted archive.)*
- **Green** means the record is complete and honest, not that the scanners did well. Red
  reasons, listed in the record:
  - a run gap;
  - a standing gap that has no argument;
  - an argument in `holes.toml` for a standing gap the harness no longer has. This only
    happens when someone changes the harness.
- **A red record is still committed and shown.** The README puts a line above the table
  naming each red reason, for example "Red this run: Cisco skill-scanner did not run:
  <error>." Nobody has to act on it; the next week's run may be green. *(Builder's call,
  settled in review.)*
- Commands:
  - `run`: a fresh run that draws a seed and writes the record. It deletes the old
    record first, then writes the new one atomically.
  - `check RECORD`: re-runs with the record's seed and versions, and compares.
  - `render`: writes the README table from the record.
  - `replay SAMPLE`: regenerates one sample from a record for inspection. It never writes
    a record.
- Exit codes: 0 green (for `check`, the same result), 1 red (or a different result), 2
  couldn't run.

### The README

- A short paragraph on what the benchmark is and why it exists.
- The table:
  - The control row comes first.
  - Asserted rows are marked.
  - Each cell shows catches both ways and the twins, like "3/5 blocked · 5/5 reported"
    over "twins: 0 blocked, 1 reported".
- The date, seed, scanner versions and a link to `record.json`.
- How to `check` a record yourself.
- The argued gaps, and a link to `NEIGHBORS.md`.
- The origin story, in a sentence or two: issue #1, credited to nedlir.

### Weekly CI

- A GitHub Actions workflow on a weekly schedule plus manual dispatch, on
  `ubuntu-latest`, using only `GITHUB_TOKEN`.
- It installs the latest scanner releases, then does `run` and `render`, and commits
  `record.json` and `README.md`.
- **It never fails the workflow.** A broken scanner shows up as "not run." If the harness
  itself can't run (exit 2), the workflow commits nothing and writes a job summary. The
  README's date shows how stale the table is.
- GitHub may pause scheduled workflows after 60 days without repository activity. That
  is accepted; the table then simply stops updating.

### One-time sprint tasks

These are outward-facing, so each needs the owner's go-ahead at the time.

- **PyPI 0.4.1 retires the scanner. It is built from the `v0.4.0` tag, not from `main`.**
  Every command still runs and prints its findings as before, with three changes:
  - a deprecation notice that SkillScan is retired and its results are not a security
    verdict, pointing to SkillSpector, Cisco skill-scanner and touchstone;
  - it never prints PASS;
  - it exits with code 2 ("couldn't give a verdict") instead of 0 or 1, in text, JSON
    and SARIF output alike.

  Anyone running it unpinned in CI gets a failing build that says why. Anyone pinned to
  0.4.0 is unaffected. *(Owner's decision.)* Partial fixes were rejected because they
  wouldn't end false PASSes: a lone CRITICAL finding, a frontmatter payload, prose
  instructions and obfuscation all pass 0.4.0. Existing users include aomi-labs/skills,
  which ships a SkillScan report as security evidence for a crypto skill. The old
  `release.yml` publishes through PyPI
  trusted publishing (`id-token: write`; the repo has no secrets). PyPI's trusted
  publisher is tied to the repo's owner and name, so **0.4.1 ships before any rename**.
- **Reply on issue #1 and close it.** Credit nedlir, confirm the bypass reproduces, and
  explain that 0.4.1 retires the scanner rather than patching it. Link touchstone, where
  `.pyc` substitution is technique 2.
- **Update the GitHub repo:**
  - Rename it to `touchstone`, after 0.4.1 is on PyPI.
  - Set a description that still contains "skill scanner", so search finds it.
  - Update the topics.
- **touchstone itself is not published to PyPI.** It's run from a checkout.
- No `PREDICTIONS.md`: dropped by the owner on 2026-12-19. Anyone can re-run the record,
  which is stronger evidence than a guess.

### Success

- The table is published with at least 7 proven techniques against 3 scanners.
- `check` reproduces a CI record on the owner's Mac.
- A scheduled run commits a new record with nobody touching it.

## Left to the builder

- Package layout and CLI framework.
- The variation space per technique.
- How the sinkhole is implemented.
- Each adapter's exact invocation and mapping, following the rule above.
- The number of variants and the CI time budget.
- How scanners are cut off from the network.
- Whether the generated samples are uploaded as a short-lived CI artifact. They must
  never be committed.

## Decided by the owner

- Replace the old scanner on `main`, and don't keep it alongside.
- The strongest answer key: seeds plus proof by detonation.
- No recurring cost: no API keys, no LLM modes, no Snyk.
- Approach 1, with the weekly CI run.
- 0.4.1 retires the scanner.
- The name is touchstone.

## Changed while planning (2026-12-07)

Found by running the real tools; the owner approves these with the plan.

- Results show **blocked** and **reported** separately (see Scanners).
- A twin must run and make its expected request to count as proven.
- The detonation image is the full `python:3.12-bookworm`, so nothing is installed at
  run time and the pin covers `curl`.
- Samples use HTTPS, so a scanner can't key on plain `http://`.
