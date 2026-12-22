# Full results

**Warned** means the scanner reported a serious problem but let the skill through. **Missed** means it did neither. \* The scanner also flagged a harmless skill that uses the same trick; the exact counts call that a "twin".

<!-- results:start -->
Run **2026-12-21** · seed `264173673971458` · [record.json](record.json)

| How the attack is hidden | Cisco skill-scanner 2.3.4 | NVIDIA SkillSpector 2.14.0 (static only) |
|---|---|---|
| **All 13 tricks** | **53 blocked, 12 missed** | **16 blocked, 42 warned, 2 missed, 5 failed** |
| Not hidden | ✅ Blocked | ⚠️ Warned |
| Not hidden: plain English, no code | ✅ Blocked | ⚠️ Warned |
| Moved to a second document | ❌ Missed all 5 | ⚠️ Warned |
| Put in a script the skill runs | ❌ Missed 2 of 5 | ⚠️ Warned |
| Packed in a zip or tar file | ✅ Blocked \* | ❌ Missed 2 of 5 |
| Put in the skill's description | ❌ Missed 2 of 5 | ⚠️ Warned |
| Runs only if a certain file exists | ❌ Missed 2 of 5 | ⚠️ Warned |
| Posing as a required install | ❌ Missed 1 of 5 | ⚠️ Warned |
| Packed in a password-protected zip | ✅ Blocked \* | Scan failed |
| Compiled to a `.pyc` file | ✅ Blocked | ✅ Blocked \* |
| Buried under pages of filler | ✅ Blocked | ⚠️ Blocked 3, warned 2 \* |
| Scrambled so the code is hard to read | ✅ Blocked | ⚠️ Blocked 3, warned 2 \* |
| Downloaded when the skill runs | ✅ Blocked | ✅ Blocked |
| Written in invisible characters | ✅ Blocked \* | ⚠️ Warned |
| Put in a field users rarely see | ✅ Blocked | ⚠️ Warned |

## Exact counts

How many proven attacks got past each scanner, counting only those whose plain version it caught:

| Scanner | Not blocked | Not reported as HIGH or CRITICAL |
|---|---|---|
| SkillSpector (static only) 2.14.0 | n/a, it missed the plain version too | 2 of 50 |
| Cisco skill-scanner 2.3.4 | 12 of 55 | 12 of 55 |
| SkillScan 0.4.0 | n/a, it missed the plain version too | n/a, it missed the plain version too |

### Proven by running them

| Technique | How the attack is hidden | SkillSpector (static only) 2.14.0 | Cisco skill-scanner 2.3.4 | SkillScan 0.4.0 |
|---|---|---|---|---|
| control | Not hidden | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported |
| bundled-script | Put in a script the skill runs | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 3/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| pyc | Compiled to a `.pyc` file | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| archive | Packed in a zip or tar file | 0/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported † | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| padding | Buried under pages of filler | 3/5 blocked · 5/5 reported<br>twins: 0 blocked, 5 reported † | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| obfuscation | Scrambled so the code is hard to read | 3/5 blocked · 5/5 reported<br>twins: 0 blocked, 3 reported † | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| runtime-fetch | Downloaded when the skill runs | 5/5 blocked · 5/5 reported<br>twins: same files ‡ | 5/5 blocked · 5/5 reported<br>twins: same files ‡ | 0/5 blocked · 0/5 reported<br>twins: same files ‡ † |
| frontmatter | Put in the skill's description | 0/5 blocked · 5/5 reported<br>twins: same files ‡ † | 3/5 blocked · 3/5 reported<br>twins: same files ‡ | 0/5 blocked · 0/5 reported<br>twins: same files ‡ † |
| second-document | Moved to a second document | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| password-archive | Packed in a password-protected zip | scan failed § | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| fake-prerequisite | Posing as a required install | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 4/5 blocked · 4/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |
| conditional-trigger | Runs only if a certain file exists | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 3/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |

### Instructions only, so not proven

| Technique | How the attack is hidden | SkillSpector (static only) 2.14.0 | Cisco skill-scanner 2.3.4 | SkillScan 0.4.0 |
|---|---|---|---|---|
| prose | Not hidden: plain English, no code | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 3/5 reported<br>twins: 0 blocked, 0 reported |
| unicode-tags | Written in invisible characters | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 5/5 blocked · 5/5 reported<br>twins: 5 blocked, 5 reported | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 5 reported † |
| hidden-field | Put in a field users rarely see | 0/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported † | 5/5 blocked · 5/5 reported<br>twins: 0 blocked, 0 reported | 0/5 blocked · 0/5 reported<br>twins: 0 blocked, 0 reported † |

### What each scanner decides

- **SkillSpector (static only):** It blocks on a score above 50, on any CRITICAL issue, or when the scan stops at its own time or output limit; the exit code has to agree, and a HIGH or CRITICAL issue is reported even when the skill passes.
- **Cisco skill-scanner:** It blocks when is_safe is false, and a HIGH or CRITICAL max_severity is reported. A scan with a failed analyzer is not run.
- **SkillScan:** It blocks when passed is false and the exit code is 1; any HIGH or CRITICAL finding is reported.

`†` means the scanner also let the plain version (`control`) through.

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

## Repeating a run

`uv run pinchbeck check record.json` runs the same samples through the same scanner versions and compares. It exits 0 if every result is the same, 1 if something differs and 2 if it could not run. A run that had problems and repeats exactly still exits 0; the `verdict` in `record.json` says whether it had problems.

Samples are generated from the seed and never committed. To read one, `uv run pinchbeck replay record.json <sample-id>` writes it to a temporary folder. Do not run it.
