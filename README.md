# touchstone

A reproducible evasion benchmark for AI agent skill scanners. For each technique it generates a malicious skill and a harmless twin from one seed, proves the code-level samples by running them in an offline Docker network against an HTTPS sinkhole, then runs each scanner in its own offline container and records what it caught and what it missed.

SkillScan was bypassed with a `.pyc`, reported by @nedlir in issue #1. That bypass is now row `pyc`, and this repository exists to test that class of miss across scanners.

<!-- results:start -->
<!-- results:end -->

`uv run touchstone check record.json` re-runs the same seed and scanner versions and compares; exit 0 means every result is the same, 1 means something differs, and 2 means it could not run. A run that was red and repeats exactly still exits 0; the record's `verdict` says whether it was red.

Samples are generated from the seed and never committed. `uv run touchstone replay record.json <sample-id>` writes one sample to a temporary folder for reading; do not run it.

Prior art and how this differs are in [NEIGHBORS.md](NEIGHBORS.md).
