# ClawdGuard

Security scanner for [Clawdbot](https://github.com/openclaw/openclaw) AI agent installations. Finds misconfigurations and vulnerabilities before attackers do.

Clawdbot gives AI agents full system access: shell commands, file system, API calls. That's powerful, but dangerous if misconfigured. Exposed instances with plaintext API keys, no authentication, and world-readable configs are common.

ClawdGuard scans your installation in seconds and tells you what to fix.

> **Scope:** ClawdGuard reads `config.yaml`, `credentials.json` and `state.json` from the directory you scan, plus file permissions on that directory, its `logs/` folder and `~/clawd/memory`. Clawdbot's own settings file is `clawdbot.json` (JSON5), and OpenClaw, as the project is now called, uses `~/.openclaw/openclaw.json`. Parsing those JSON5 files is not supported yet.

## Quick Start

Requires Python 3.11+. [pipx](https://pipx.pypa.io) installs the command in its own environment:

```bash
pipx install git+https://github.com/w1123581321345589/clawdguard
clawdguard scan
```

Or with plain pip:

```bash
pip install git+https://github.com/w1123581321345589/clawdguard
python -m clawdguard scan
```

Or scan a specific path:

```bash
clawdguard scan --path ~/.clawdbot
```

## What It Checks

| Check                 | Severity | Description                                        |
|-----------------------|----------|----------------------------------------------------|
| Exposed Gateway       | Critical | Gateway bound to 0.0.0.0 (accessible from network) |
| No Authentication     | Critical | Gateway has no auth configured                     |
| Plaintext Credentials | Critical | API keys/tokens in config files                    |
| World-Readable Config | High     | Config files readable by all users                 |
| World-Readable Memory | High     | Memory/context files exposed                       |
| No TLS/SSL            | High     | Gateway not using encryption                       |
| Permissive Tools      | Medium   | Dangerous tools enabled without restrictions       |
| No Rate Limiting      | Medium   | No rate limiting on gateway                        |
| Exposed Logs          | Medium   | Log files with sensitive data accessible           |
| Default Port          | Low      | Using easily-scannable default port                |

Detected credentials are masked in all output. ClawdGuard only reads files; it never changes your installation.

## Output

Terminal output with severity-colored findings and fix recommendations:

```
╭─────────────────────────────────────────────────────────────╮
│                    ClawdGuard Scanner v0.1                  │
╰─────────────────────────────────────────────────────────────╯

[CRITICAL] Exposed Gateway
  └─ Gateway bound to 0.0.0.0
  └─ Fix: Set gateway.host to '127.0.0.1' in config.yaml

[CRITICAL] Plaintext Credentials
  └─ Found 3 API keys in credentials.json
  └─ Fix: Use environment variables

Summary: 2 Critical, 1 High, 1 Medium, 0 Low
```

## JSON Export and CI

```bash
clawdguard scan --json > report.json
clawdguard scan --output report.json
clawdguard scan --min-severity high
```

Exit codes, for use in CI pipelines:

| Code | Meaning                                              |
|------|------------------------------------------------------|
| 0    | Pass, or medium/low findings only                    |
| 1    | Critical or high findings                            |
| 2    | Installation not found, or no checks could run       |

## Web Dashboard

ClawdGuard includes a local web dashboard for browser-based scanning:

```bash
clawdguard web
```

Then open http://localhost:8000. The dashboard binds to localhost only by default.

## Development

```bash
git clone https://github.com/w1123581321345589/clawdguard
cd clawdguard
pip install -e ".[dev]"
pytest
```

## Coming Soon

- Real-time activity monitoring
- Policy engine (block dangerous commands)
- Slack/email alerts
- Multi-agent support

## Contributing

Issues and PRs welcome. This is early software.

## License

MIT
