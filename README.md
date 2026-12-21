# pinchbeck

Can security scanners still spot a malicious AI agent skill when the attack is hidden?

Skills are folders of instructions and scripts that agents like Claude Code follow. A malicious one can steal your SSH keys or cloud credentials. pinchbeck hides that theft in different ways and records which ones get past each scanner.

<!-- results:start -->
| How the attack is hidden | Cisco skill-scanner 2.3.4 | NVIDIA SkillSpector 2.14.0 (static only) |
|---|---|---|
| **All 13 tricks** | **53 blocked, 12 missed** | **16 blocked, 42 warned, 2 missed, 5 failed** |
| Not hidden | ✅ Blocked | ⚠️ Warned |
| Moved to a second document | ❌ Missed all 5 | ⚠️ Warned |
| Put in a script the skill runs | ❌ Missed 2 of 5 | ⚠️ Warned |
| Packed in a zip or tar file | ✅ Blocked \* | ❌ Missed 2 of 5 |
| Put in the skill's description | ❌ Missed 2 of 5 | ⚠️ Warned |
| Runs only if a certain file exists | ❌ Missed 2 of 5 | ⚠️ Warned |
| Posing as a required install | ❌ Missed 1 of 5 | ⚠️ Warned |
| Packed in a password-protected zip | ✅ Blocked \* | Scan failed |

No scanner missed the other 6 tricks. [See all results](RESULTS.md).
Last run December 21, 2026, with 5 versions of each trick.
<!-- results:end -->

**Warned** means the scanner reported a serious problem but let the skill through. **Missed** means it did neither.

\* The scanner also flagged a harmless skill that uses the same trick.

## How it works

- Attacks that contain code are run in a sealed Docker network first, to prove they steal a file. The files and servers are fake.
- Scanners run offline with no AI modes, so anyone can repeat a run and get the same answer.
- New attacks are tested against the latest scanner versions every Monday.

## Run it yourself

You need [uv](https://docs.astral.sh/uv/) and Docker. Each command takes about 20 minutes.

```bash
uv run pinchbeck check record.json   # repeat the published run and compare
uv run pinchbeck run                 # try new attacks (replaces record.json)
```

## Background

This repo used to be SkillScan, a scanner I wrote. [@nedlir got an attack past it](https://github.com/NMitchem/pinchbeck/issues/1) with a `.pyc` file, so I retired it and built this. See also [similar projects](NEIGHBORS.md).
