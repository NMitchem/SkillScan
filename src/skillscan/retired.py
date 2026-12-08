"""SkillScan is retired. No command gives a security verdict."""

NOTICE = (
    "SkillScan is retired and its results are not a security verdict. "
    "It reads only SKILL.md and misses code in bundled files "
    "(https://github.com/NMitchem/SkillScan/issues/1). "
    "Use NVIDIA SkillSpector or Cisco skill-scanner. "
    "https://github.com/NMitchem/SkillScan now compares scanners."
)

# "couldn't give a verdict"
EXIT_NO_VERDICT = 2
