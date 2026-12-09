# ClawdGuard

ClawdGuard checks a Clawdbot install for the settings that let someone else into your agent, like a gateway listening on the network with no token, or API keys sitting in a config file any user on the machine can read. It reads Moltbot and OpenClaw installs too, since those are the same project under its next two names.

One command, nothing to install. Run it on the machine where your agent lives and ClawdGuard reads the install's config and file permissions in seconds, then tells you what to fix. It runs beside your agent, not inside it, and never changes anything.

The first version went up on January 27, 2026, the day Clawdbot was renamed Moltbot. That week, security researchers were finding hundreds of Clawdbot gateways open on the internet, many with no auth at all.

## Run it

With [uv](https://docs.astral.sh/uv/), one line pulls it from GitHub and runs it:

```bash
uvx --from git+https://github.com/w1123581321345589/clawdguard clawdguard scan
```

To keep the `clawdguard` command around, install it with [pipx](https://pipx.pypa.io) or pip. It needs Python 3.11 or newer.

```bash
pipx install git+https://github.com/w1123581321345589/clawdguard
clawdguard scan
```

With no arguments, `clawdguard scan` finds the install on its own. To scan a specific one, pass a state directory or a config file:

```bash
clawdguard scan --path ~/.openclaw
clawdguard scan --path ~/.openclaw/openclaw.json
```

## Supported installs

The project has been renamed twice, and ClawdGuard reads all three layouts. The `config.yaml` format from ClawdGuard 0.1 still works too.

| Install  | Dates                  | State directory              | Config file                      |
|----------|------------------------|------------------------------|----------------------------------|
| Clawdbot | until Jan 27, 2026     | `~/.clawdbot`                | `clawdbot.json` (JSON5)          |
| Moltbot  | Jan 27 to Jan 30, 2026 | `~/.moltbot` or `~/.moldbot` | `moltbot.json` or `moldbot.json` |
| OpenClaw | since Jan 30, 2026     | `~/.openclaw`                | `openclaw.json` (JSON5)          |
| Legacy   | ClawdGuard 0.1 targets | any directory                | `config.yaml`                    |

Without `--path`, it looks in these places in order and scans the first one it finds:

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

Once the search reaches a variable that's set, it stops there, the same way the gateway would. A config path that doesn't exist yet gets scanned as an install running on defaults. If nothing turns up, ClawdGuard exits with code 2 and lists every place it looked.

## What it checks

Twelve of the fourteen checks started from a rule in OpenClaw's own security audit, so a finding here traces back to the same rule there. `no-tls` and `world-readable-memory` are ClawdGuard's, and so is the API-key half of `plaintext-credentials`.

| ID | Severity | Flags | Built-in audit rule |
|----|----------|-------|---------------------|
| `exposed-gateway` | Critical | Gateway bound beyond loopback with no token or password | `gateway.bind_no_auth` |
| `loopback-no-auth` | Critical | OpenClaw only: no gateway token or password, even on loopback | `gateway.loopback_no_auth` |
| `public-funnel` | Critical | Tailscale Funnel turned on, which puts the gateway on the public internet | `gateway.tailscale_funnel` |
| `plaintext-credentials` | Critical / Medium | Provider API keys in the config file (critical), or the gateway password stored there instead of in an env var (medium) | `config.secrets.gateway_password_in_config` |
| `config-permissions` | Critical / Medium | Config file writable by others or readable by everyone (critical), group-readable or a symlink (medium) | `fs.config.*` |
| `state-dir-permissions` | Critical / Medium | State directory writable by everyone (critical), group-writable, readable by others or a symlink (medium) | `fs.state_dir.*` |
| `credentials-permissions` | Critical / Medium | `credentials/` writable by others (critical) or readable by others (medium) | `fs.credentials_dir.*` |
| `auth-profiles-permissions` | Critical / Medium | `auth-profiles.json`, which holds provider API keys, writable by others (critical) or readable by others (medium) | `fs.auth_profiles.*` |
| `no-tls` | High | Gateway on the network (`lan`, or `custom` with a non-loopback address) without TLS or Tailscale Serve | none |
| `world-readable-memory` | High | Agent memory files readable by other users | none |
| `insecure-control-ui` | Medium | Control UI allowing token auth over plain HTTP, or device auth turned off | `gateway.control_ui.insecure_auth` (retired) |
| `weak-gateway-token` | Medium | Gateway token shorter than 24 characters | `gateway.token_too_short` |
| `log-redaction-off` | Medium | `logging.redactSensitive` set to `"off"` | `logging.redact_off` (retired) |
| `exposed-logs` | Medium | Log files readable by other users | `fs.log_file.perms_readable` |

These mappings come from OpenClaw's source as of November 27, 2026. OpenClaw moves fast. It has since retired the settings behind `insecure-control-ui` and `log-redaction-off`, so those two only matter on older installs.

A Clawdbot or Moltbot install with an empty config binds to loopback and passes. Current OpenClaw wants a gateway token or password even on loopback, and its own audit calls the gap critical. If the config can't be parsed, the scan says so and never counts as a pass.

ClawdGuard doesn't look at channels, plugins or models. OpenClaw's built-in `openclaw security audit` does, and its `--fix` flag can tighten file permissions for you. Run both.

### `config.yaml` targets from 0.1

The original ten checks still run when the target is a directory with a `config.yaml`:

| Check                 | Severity | Description                                        |
|-----------------------|----------|----------------------------------------------------|
| Exposed Gateway       | Critical | Gateway bound to 0.0.0.0 (accessible from network) |
| No Authentication     | Critical | Gateway has no auth configured                     |
| Plaintext Credentials | Critical | API keys or tokens in config files                 |
| World-Readable Config | High     | Config files readable by other users               |
| World-Readable Memory | High     | Memory files readable by other users               |
| No TLS/SSL            | High     | Gateway not using encryption                       |
| Permissive Tools      | Medium   | Dangerous tools enabled without restrictions       |
| No Rate Limiting      | Medium   | No rate limiting on the gateway                    |
| Exposed Logs          | Medium   | Log files readable by other users                  |
| Default Port          | Low      | Gateway on the default port, 18789                 |

### What it doesn't do

- It doesn't follow files pulled in with `$include`.
- SecretRefs (secrets loaded from an env var, a file or a command) count as configured and aren't resolved.
- Keys in the `.env` file next to the config are where the project tells you to put them, so they don't get flagged as plaintext.
- On Windows, the permission checks skip.

Secrets are always masked. On a real install the report names only the type of key, and on a 0.1-style target it shows a vendor key's first eight characters.

## Output

A scan of an OpenClaw install with three problems:

```
╭──────────────────────────────────────────────────────────────────────────────╮
│  ClawdGuard Scanner v0.2.1                                                   │
│  Security scanner for Clawdbot, Moltbot and OpenClaw                         │
╰──────────────────────────────────────────────────────────────────────────────╯

Scanning: ~/.openclaw
Install: OpenClaw, config ~/.openclaw/openclaw.json

CRITICAL Config File Permissions
  └─ Every user on this machine can read the config file
  └─ Fix: chmod 600 ~/.openclaw/openclaw.json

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

Overall: FAIL (critical issues found)

Run 'clawdguard scan --help' for more options
Report issues: https://github.com/w1123581321345589/clawdguard
```

## JSON and CI

```bash
clawdguard scan --json > report.json
clawdguard scan --output report.json
clawdguard scan --min-severity high
```

The JSON report includes the install type, the config path and the state directory.

| Exit code | Meaning                                    |
|-----------|--------------------------------------------|
| 0         | Pass, or medium and low findings only      |
| 1         | Critical or high findings                  |
| 2         | Install not found, or no checks could run  |

ClawdGuard doesn't need OpenClaw installed, so you can point it at a copied state directory, a container volume or a backup.

## Dashboard

```bash
clawdguard web
```

Then open http://localhost:8000. It runs the same scan in your browser. It only listens on localhost unless you pass `--host`, and it warns you when you do.

## Development

```bash
git clone https://github.com/w1123581321345589/clawdguard
cd clawdguard
pip install -e ".[dev]"
pytest
```

[CHANGELOG.md](CHANGELOG.md) has what changed in each version.

## Coming Soon

- Real-time activity monitoring
- Policy engine (block dangerous commands)
- Slack/email alerts
- Multi-agent support

## Contributing

Issues and PRs welcome. This is early software.

## License

MIT
