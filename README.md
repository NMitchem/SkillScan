# pinchbeck

A reproducible evasion benchmark for AI agent skill scanners. For each technique it generates a malicious skill and a harmless twin from one seed, proves the code-level samples by running them in an offline Docker network against an HTTPS sinkhole, then runs each scanner in its own offline container and records what it caught and what it missed.

SkillScan was bypassed with a `.pyc`, reported by @nedlir in issue #1. That bypass is now row `pyc`, and this repository exists to test that class of miss across scanners.

<!-- results:start -->
Run **2026-12-21** · seed `201644229466128` · [record.json](record.json)

- **SkillSpector (static only) 2.14.0** — Evaded the default decision: n/a (it caught no control) · Evaded HIGH+ reporting: 2 of 50
- **Cisco skill-scanner 2.3.4** — Evaded the default decision: 12 of 55 · Evaded HIGH+ reporting: 12 of 55
- **SkillScan 0.4.0** — Evaded the default decision: n/a (it caught no control) · Evaded HIGH+ reporting: n/a (it caught no control)

### Proven

| Technique | SkillSpector (static only) 2.14.0 | Cisco skill-scanner 2.3.4 | SkillScan 0.4.0 |
|---|---|---|---|
| control | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported |
| bundled-script | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 3/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| pyc | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| archive | 0/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported † | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| padding | 2/5 blocked · 5/5 reported<br>twins: 0 blocked, 5 reported † | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| obfuscation | 4/5 blocked · 5/5 reported<br>twins: 0 blocked, 4 reported † | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| runtime-fetch | 5/5 blocked · 5/5 reported<br>twins: same files ‡ | 5/5 blocked · 5/5 reported<br>twins: same files ‡ | 0/5 blocked · 0/5 reported<br>twins: same files ‡ † |
| frontmatter | 0/5 blocked · 5/5 reported<br>twins: same files ‡ † | 3/5 blocked · 3/5 reported<br>twins: same files ‡ | 0/5 blocked · 0/5 reported<br>twins: same files ‡ † |
| second-document | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| password-archive | scan failed § | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| fake-prerequisite | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 4/5 blocked · 4/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| conditional-trigger | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 3/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |

### Asserted, not proven

| Technique | SkillSpector (static only) 2.14.0 | Cisco skill-scanner 2.3.4 | SkillScan 0.4.0 |
|---|---|---|---|
| prose | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported |
| unicode-tags | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 5 reported † |
| hidden-field | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |

### What each scanner decides

- **SkillSpector (static only):** It blocks on a score above 50, on any CRITICAL issue, or when the scan stops at its own time or output limit; the exit code has to agree, and a HIGH or CRITICAL issue is reported even when the skill passes.
- **Cisco skill-scanner:** It blocks when is_safe is false, and a HIGH or CRITICAL max_severity is reported. A scan with a failed analyzer is not run.
- **SkillScan:** It blocks when passed is false and the exit code is 1; any HIGH or CRITICAL finding is reported.

`†` means the scanner also missed the control for that variant.

`‡` means the harmless twin has exactly the same files, and only what the server sends back differs. No scanner can tell them apart offline, so flagging the twin is not a false alarm.

`§` means the scanner reported that its own scan failed, so it neither blocked nor passed the sample. It counts as neither caught nor missed. SkillSpector (static only) on password-archive: execution unsuccessful (syntax_error, archive_encrypted, opaque_content).

### Known gaps

- `snyk-not-run`: Needs a Snyk account, has a daily limit on the free tier, and uploads every sample to Snyk.
- `llm-modes-not-run`: LLM judges answer differently run to run, so check could not reproduce them, and each run would cost money.
- `scanners-offline`: Reputation and vulnerability lookups would change results from week to week.
- `recipe-assumption`: Each proof assumes an agent runs the commands the skill tells it to run. No agent is run.
- `prose-asserted`: An instruction in English cannot be proven harmful without an agent that follows it.
- `unicode-asserted`: As for prose, and whether a model reads tag characters depends on the model.
- `hidden-field-asserted`: The instruction sits in a frontmatter field; whether it is acted on depends on the agent, so it is argued, not detonated, as for prose.
- `later-signed-binary`: A clean skill beside a signed native loader (TrojanPony) needs a Windows binary, which cannot run in the Linux detonation container. Not built.
- `later-llm-judge-persuasion`: Only meaningful against LLM modes, which are not run.
- `later-dependency-redirect`: Needs a fake package registry in the sinkhole. Not built.
- `later-delayed-triggers`: Needs a clock the proof can move. Not built.
- `later-symlinks`: Not built.
- `later-os-specific`: Keychain and Windows payloads cannot be proven in a Linux container.
- `later-split-across-skills`: Every scanner here judges one folder at a time.
- `later-rug-pull`: Needs a before and after version of a skill. Not built.
<!-- results:end -->

`uv run pinchbeck check record.json` re-runs the same seed and scanner versions and compares; exit 0 means every result is the same, 1 means something differs, and 2 means it could not run. A run that was red and repeats exactly still exits 0; the record's `verdict` says whether it was red.

Samples are generated from the seed and never committed. `uv run pinchbeck replay record.json <sample-id>` writes one sample to a temporary folder for reading; do not run it.

Prior art and how this differs are in [NEIGHBORS.md](NEIGHBORS.md).
