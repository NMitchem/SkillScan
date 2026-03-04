# SkillScan

**Scan it. Predict it. Test it.**

A security scanner for SKILL.md agent skill files. SkillScan audits skill
definitions used by AI coding agents (Claude Code, OpenClaw, etc.) and flags
dangerous patterns before they reach your machine.

## Installation

```bash
pip install skillscan
```

Requires Python 3.10+.

## Quick Start

Scan a single skill file:

```bash
skillscan audit path/to/SKILL.md
```

Scan a directory of skills:

```bash
skillscan audit ./skills/ --dir
```

Output as JSON or SARIF:

```bash
skillscan audit SKILL.md --format json
skillscan audit SKILL.md --format sarif
```

## CLI Reference

### `skillscan audit`

Audit one or more SKILL.md files for security threats.

```
skillscan audit <path> [options]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--dir` | Treat path as a directory and scan all skills inside it | `false` |
| `--format {text,json,sarif}` | Output format | `text` |
| `--threshold <float>` | Risk score threshold for pass/fail (0.0-10.0) | `6.0` |
| `--no-color` | Disable ANSI color codes in text output | `false` |
| `--llm` | Enable optional LLM-powered analysis | `false` |
| `--provider {auto,claude,openai,gemini,ollama}` | LLM provider to use | `auto` |

Exit code is `0` if all skills pass, `1` if any skill fails or on error.

### `skillscan install`

Fetch, scan, and install a skill in one step.

```
skillscan install <source> [options]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--target <dir>` | Override install directory | auto-detect |
| `--threshold <float>` | Risk score threshold for pass/fail | `6.0` |
| `--force` | Install even if the scan fails | `false` |
| `--no-color` | Disable ANSI color codes | `false` |

Sources can be a local path, a GitHub URL, or a direct HTTP URL to a SKILL.md file.

## Detection Coverage

SkillScan combines 8 built-in analyzers with a YAML rule engine containing 59 rules
across 7 categories.

### Built-in Analyzers

| Analyzer | What it detects |
|----------|-----------------|
| `shell` | Dangerous shell commands, sudo usage, privilege escalation |
| `macos` | macOS-specific threats (LaunchAgents, TCC bypass, Gatekeeper) |
| `obfuscation` | Base64-encoded payloads, hex strings, Unicode tricks |
| `url` | Suspicious URLs, IP-based endpoints, known malicious domains |
| `envvar` | Reads of sensitive environment variables and credentials |
| `entitlement` | Overly broad macOS entitlements and permissions |
| `typosquat` | Typosquatted package names in npm, pip, and other registries |
| `pattern` | General suspicious patterns (eval, exec, dynamic code loading) |

### YAML Rule Categories

| Category | Rules | Description |
|----------|------:|-------------|
| Prompt Injection | 12 | Instruction override, role hijacking, delimiter attacks |
| MCP Security | 8 | Tool poisoning, schema manipulation, permission escalation |
| SSRF & Cloud | 6 | Internal network probing, cloud metadata access |
| Exfiltration | 8 | Data theft via DNS, HTTP, webhooks, and side channels |
| Credentials | 10 | Hardcoded keys, token extraction, keychain access |
| Supply Chain | 10 | Dependency confusion, post-install scripts, registry attacks |
| Unicode Attacks | 5 | Bidi overrides, homoglyph substitution, invisible characters |

Rules are defined in `src/skillscan/data/rules/` as YAML files. Each rule includes
a regex pattern, severity level, and descriptive message.

## GitHub Action

Add SkillScan to your CI pipeline to block malicious skills before merge.

```yaml
name: SkillScan
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: noahmitchem/LocalEvo@main
        with:
          path: '.'
          threshold: '6.0'
          format: 'sarif'
          upload-sarif: 'true'
```

When `upload-sarif` is enabled, findings appear directly in the GitHub Security tab.

## Contributing

### Adding Rules

1. Create or edit a YAML file in `src/skillscan/data/rules/`.
2. Follow the existing format:

```yaml
category: your_category
rules:
  - id: YOUR_RULE_ID
    pattern: "regex pattern here"
    severity: high
    message: "Description of what this rule detects"
```

3. Add tests in `tests/` to verify your rules fire on expected input.
4. Run the full test suite: `pytest tests/ -v`

### Running Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

## Roadmap

- **v0.2** (current) -- Static analysis with YAML rules, SARIF output, GitHub Action
- **v0.3** -- Predict: ML-based risk scoring and behavioral prediction
- **v0.4** -- Test: Sandbox execution and runtime threat detection

## License

MIT -- see [LICENSE](LICENSE) for details.
