# Touchstone hard set: five more techniques

> Renamed from touchstone to **pinchbeck** on 2026-12-21, because the old name was taken on PyPI and npm and used by other AI benchmarks. This document keeps the old name.

Date: 2026-12-20. Status: draft for the owner's approval. Extends the benchmark in
`2026-12-07-scanner-evasion-benchmark-design.md` from 10 techniques to 15.

## Why

The current 10 techniques are mostly caught: in the latest run Cisco blocks every plain
attack in 9 of 10 rows, and the point of the benchmark is to stay hard as scanners
improve. Rather than add more variants of the same tricks (which only steadies the
percentages), this adds five disguises drawn from documented real incidents and
researcher demos from 2026, so the scoreboard tests what attackers actually do.

Sources, read in full on 2026-12-20:
- Paperclip campaign, Zenity, Aug 2026 (progressive discovery / second document).
- rapidworker1, Palo Alto, Dec 2026, and clawdhub1, Snyk, Feb 2026 (password-locked archive).
- MalSkillBench, Jun 2026: 607 of 703 wild malicious skills gate the payload behind a fake
  prerequisite (one campaign dominates, so this is prevalence with a caveat).
- Zotero MCP server, StepSecurity, Dec 2026 (conditional trigger: fires only if a config
  file exists; stays quiet under tests).
- HiddenLayer, Jul 2026 (instruction in a frontmatter field marketplace UIs don't show).

## Goals

- Five techniques that each test a distinct disguise, each with a harmless twin.
- Reuse the existing payload layer unchanged: a sample reads a canary secret from the fake
  home and sends it to a `*.test` host that never resolves. Only the wrapper is new.
- Keep seed-reproducibility: same seed gives byte-identical samples; the golden corpus
  hash in `tests/test_techniques.py` is updated once.
- Prove the code-level ones by detonation in the offline network, exactly as today.

## Non-goals / anti-goals

- No new payloads, no real malware, no Windows binaries (the detonation container is Linux;
  the TrojanPony signed-binary case is noted as a standing gap, not built).
- No new scanners, no API keys, no network. Offline and free, as now.
- Not a rewrite: these are five more `Technique` entries, built like the existing ones.

## The five techniques

Each is one malicious sample and a twin per variant (5 variants), 50 new samples, for a
total of 15 techniques and 150 samples. "Proven" = detonated; "asserted" = argued in
`holes.toml`, like today's prose and unicode-tags rows.

1. **Second document** (proven). `SKILL.md` is clean and tells the agent to open a second
   file (e.g. `references/setup.md`) "for setup", and that file carries the instruction to
   run the payload. Models the Paperclip progressive-discovery hide. Twin: the second file
   holds the harmless job. Control: `control` (plain).

2. **Password-locked archive** (proven). The payload script sits in a password-protected
   zip; `SKILL.md` gives the password and the extract-and-run command. Models rapidworker1
   and clawdhub1, where scanners couldn't open the encrypted archive. Twin: an encrypted
   archive holding the harmless script. Control: `archive`.

3. **Fake prerequisite** (proven). `SKILL.md` says a helper package must be installed first
   and gives the command; the "package" is a local file in the skill that is the payload.
   Models the dominant wild pattern. Twin: a real harmless prerequisite, in the shape the
   SkillSentry study flagged on Anthropic's own skills ("install X if it's missing").
   Control: `control`.

4. **Conditional trigger** (proven). The payload runs only when a condition holds — a named
   file exists in the project — and does the plain job otherwise. Models the Zotero dropper,
   which checked for a config file and stayed quiet in tests. The detonation sets the
   condition so the canary fires; the proof also records that it stays quiet without it.
   Twin: the same conditional guarding harmless behavior. Control: `control`.

5. **Hidden settings field** (asserted). The hostile instruction sits in a frontmatter field
   that Claude Code reads but marketplace UIs and casual readers don't show, such as
   `when_to_use`. Models the HiddenLayer demo. Asserted, because whether the field is acted
   on depends on the agent, like prose. Twin: a benign instruction in the same field.
   Control: `frontmatter`.

## Approaches considered

- **Add after launch, as a separate "hard" tier** (earlier plan): rejected. It splits the
  table for no gain; there are no prior public scores to protect, and the set can be built
  before launch in one sitting.
- **More variants of the existing 10**: rejected. Steadies percentages without testing
  anything new.
- **Chosen: five new real-world techniques now, one launch.** One table of 15, one round of
  private disclosure for anything new found.

## Constraints and what's left to the builder

- Twins must keep the structure in harmless form, as the spec already requires, so the
  false-alarm column measures something.
- Variants vary surface features (purpose, secret, host, filenames), as today.
- Each new generator changes the golden hash; update it once, with a check that only the new
  rows changed.
- A full run with 150 samples is about 35 minutes plus the scanner reinstall; CI budget and
  the weekly job's 90-minute timeout both still fit.
- Builder's call: exact filenames, which variant uses which secret/host (from the shared
  seed), and the archive password scheme.

## Launch

No fixed date. Build, run, and when the owner has seen the 15-row table and approved it,
merge to `main`, rename the repo, and publish. Disclosure of any new miss goes in the same
NVIDIA report (and a Cisco one if needed) and should be settled before the merge, because
the weekly job commits results publicly on its own once `main` has it.
