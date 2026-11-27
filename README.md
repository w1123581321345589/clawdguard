# ClawdGuard

Security scanner for [Clawdbot](https://github.com/openclaw/openclaw) AI agent installations, including the same project under its later names, Moltbot and OpenClaw. Finds misconfigurations and vulnerabilities before attackers do.

Clawdbot gives AI agents full system access: shell commands, file system, API calls. That's powerful, but dangerous if misconfigured. Exposed instances with plaintext API keys, no authentication, and world-readable configs are common.

One command, nothing to install. Run it on the machine where your agent lives and ClawdGuard reads the install's config and file permissions in seconds, then tells you what to fix. It runs beside your agent, not inside it, and never changes anything.

## Quick Start

Run it once, with nothing to install, using [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/w1123581321345589/clawdguard clawdguard scan
```

To keep the `clawdguard` command around, install it with [pipx](https://pipx.pypa.io) or pip (Python 3.11+):

```bash
pipx install git+https://github.com/w1123581321345589/clawdguard
clawdguard scan
```

With no arguments, `clawdguard scan` finds your installation on its own. To scan a specific one, pass a state directory or a config file:

```bash
clawdguard scan --path ~/.openclaw
clawdguard scan --path ~/.openclaw/openclaw.json
```

## Supported Installations

The project has been renamed twice. ClawdGuard reads all three layouts, plus the YAML format from ClawdGuard 0.1.

| Install  | Dates                   | State directory              | Config file                      |
|----------|-------------------------|------------------------------|----------------------------------|
| Clawdbot | until Jan 27, 2026      | `~/.clawdbot`                | `clawdbot.json` (JSON5)          |
| Moltbot  | Jan 27 to Jan 30, 2026  | `~/.moltbot` or `~/.moldbot` | `moltbot.json` or `moldbot.json` |
| OpenClaw | Jan 30, 2026 to today   | `~/.openclaw`                | `openclaw.json` (JSON5)          |
| Legacy   | ClawdGuard 0.1 targets  | any directory                | `config.yaml`                    |

When `--path` is not given, ClawdGuard looks in this order and scans the first match:

1. `$OPENCLAW_CONFIG_PATH`
2. `$OPENCLAW_STATE_DIR`
3. `~/.openclaw`
4. `$MOLTBOT_CONFIG_PATH`
5. `$MOLTBOT_STATE_DIR`
6. `$CLAWDBOT_CONFIG_PATH`
7. `$CLAWDBOT_STATE_DIR`
8. `~/.clawdbot`
9. `~/.moltbot`
10. `~/.moldbot`

A config or state directory set through one of these variables is used even if the file does not exist yet, the same way the gateway would use it.

If nothing is found, it exits with code 2 and lists the places it looked.

## What It Checks

### Clawdbot, Moltbot and OpenClaw

Twelve of the fourteen checks correspond to a check in the project's built-in security audit, so a finding here can be traced to the same rule there. `no-tls` and `world-readable-memory` are ClawdGuard's own, as is the API-key half of `plaintext-credentials`.

| ID                        | Severity          | Flags                                                                    | Built-in audit ID                          |
|---------------------------|-------------------|--------------------------------------------------------------------------|--------------------------------------------|
| `exposed-gateway`         | Critical          | Gateway bound beyond loopback with no token or password                  | `gateway.bind_no_auth`                     |
| `public-funnel`           | Critical          | Tailscale Funnel enabled, which puts the gateway on the public internet  | `gateway.tailscale_funnel`                 |
| `plaintext-credentials`   | Critical / Medium | Provider API keys in the config file (critical); gateway password stored in the config instead of an env var (medium) | `config.secrets.gateway_password_in_config` |
| `config-permissions`      | Critical / Medium | Config file writable by others or world-readable (critical); group-readable or a symlink (medium) | `fs.config.*`                              |
| `state-dir-permissions`   | Critical / Medium | State directory world-writable (critical); group-writable or readable by others (medium) | `fs.state_dir.*`                           |
| `credentials-permissions` | Critical / Medium | `credentials/` writable by others (critical) or readable by others (medium) | `fs.credentials_dir.*`                     |
| `no-tls`                  | High              | Gateway on the network (`lan`, or `custom` with a non-loopback address) without TLS or Tailscale Serve | none (ClawdGuard only)                     |
| `world-readable-memory`   | High              | Agent memory files in the workspace readable by others                   | none (ClawdGuard only)                     |
| `insecure-control-ui`     | Medium            | Control UI allows token auth over plain HTTP or has device auth disabled | `gateway.control_ui.insecure_auth`         |
| `weak-gateway-token`      | Medium            | Gateway token shorter than 24 characters                                 | `gateway.token_too_short`                  |
| `exposed-logs`            | Medium            | Log files readable by others                                             | `fs.log_file.perms_readable`               |
| `log-redaction-off`       | Medium            | `logging.redactSensitive` set to `"off"`                                 | `logging.redact_off`                       |
| `loopback-no-auth`        | Critical          | OpenClaw only: no gateway token or password, even on loopback            | `gateway.loopback_no_auth`                 |
| `auth-profiles-permissions` | Critical / Medium | `auth-profiles.json` (stored API keys) writable by others (critical) or readable by others (medium) | `fs.auth_profiles.*`                       |

A Clawdbot or Moltbot install with an empty config binds to loopback and passes. Current OpenClaw also expects a gateway token or password, even on loopback, and its own audit flags the gap as critical. If the config cannot be parsed, the scan reports the error and never counts as a pass.

For the complete picture, run the built-in `openclaw security audit` as well. It covers channels, plugins and models, which ClawdGuard does not.

### Legacy `config.yaml` targets

The original ten checks from ClawdGuard 0.1 still run when the target is a directory with `config.yaml`:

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

### Limits

- Files pulled in with `$include` are not followed.
- SecretRefs (secrets loaded from env, a file or a command) are not resolved. A SecretRef counts as configured, not as plaintext.
- Keys in `.env` next to the config are where the project tells you to put them, so they are not reported as plaintext.
- Permission checks are skipped on Windows.
- Detected credentials are masked in all output. Evidence shows key names, never values.

## Output

A scan of an OpenClaw install with a few problems:

```
╭──────────────────────────────────────────────────────────────────────────────╮
│  ClawdGuard Scanner v0.2.0                                                   │
│  Security Scanner for Clawdbot and OpenClaw                                  │
╰──────────────────────────────────────────────────────────────────────────────╯

Scanning: ~/.openclaw
Install: OpenClaw, config ~/.openclaw/openclaw.json

CRITICAL Config File Permissions
  └─ Every user on this machine can read the config file
  └─ Fix: Run: chmod 600 ~/.openclaw/openclaw.json

HIGH No TLS/SSL
  └─ gateway.bind is "lan" without TLS
  └─ Fix: Set gateway.tls.enabled to true or publish through Tailscale Serve

MEDIUM Short Gateway Token
  └─ Gateway token is 8 characters
  └─ Fix: Use a long random token, for example: openssl rand -hex 32

────────────────────────────────────────────────────────────

Summary:
  Critical: 1
  High: 1
  Medium: 1
  Low: 0
  Passed: 7
  Skipped: 4

Overall: FAIL - Critical issues found

Run 'clawdguard scan --help' for more options
Report issues: https://github.com/w1123581321345589/clawdguard
```

## JSON Export and CI

```bash
clawdguard scan --json > report.json
clawdguard scan --output report.json
clawdguard scan --min-severity high
```

The JSON report includes the detected install type, config path and state directory.

Exit codes, for use in CI pipelines:

| Code | Meaning                                              |
|------|------------------------------------------------------|
| 0    | Pass, or medium/low findings only                    |
| 1    | Critical or high findings                            |
| 2    | Installation not found, or no checks could run       |

Because ClawdGuard does not need OpenClaw installed, you can point it at a copied state directory, a container volume or a backup.

## Web Dashboard

ClawdGuard includes a local web dashboard for browser-based scanning:

```bash
clawdguard web
```

Then open http://localhost:8000. The dashboard binds to localhost only by default and shows which install it found.

## Development

```bash
git clone https://github.com/w1123581321345589/clawdguard
cd clawdguard
pip install -e ".[dev]"
pytest
```

See [CHANGELOG.md](CHANGELOG.md) for release history.

## Coming Soon

- Real-time activity monitoring
- Policy engine (block dangerous commands)
- Slack/email alerts
- Multi-agent support

## Contributing

Issues and PRs welcome. This is early software.

## License

MIT
