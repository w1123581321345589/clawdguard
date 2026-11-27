import os
from pathlib import Path

import pytest

from clawdguard import install as inst
from clawdguard.install import (
    Install,
    discover,
    load_install,
    log_paths,
    resolve_gateway_auth,
    searched_locations,
    workspace_dir,
)


@pytest.fixture
def home(tmp_path):
    path = tmp_path / "home"
    path.mkdir()
    return path


def env_for(home: Path, **extra) -> dict[str, str]:
    return {"HOME": str(home), **extra}


def make(dir_: Path, filename: str | None = None, text: str = "{}") -> Path:
    dir_.mkdir(parents=True, exist_ok=True)
    if filename:
        (dir_ / filename).write_text(text)
    return dir_


def install_with(kind="openclaw", config=None, env=None, state_dir=Path("/nowhere")) -> Install:
    return Install(
        kind=kind,
        state_dir=state_dir,
        config_path=None,
        config={} if config is None else config,
        env=env or {},
    )


# Discovery


@pytest.mark.parametrize(
    "dirname,filename,kind",
    [
        (".openclaw", "openclaw.json", "openclaw"),
        (".clawdbot", "clawdbot.json", "clawdbot"),
        (".moltbot", "moltbot.json", "moltbot"),
        (".moldbot", "moldbot.json", "moltbot"),
    ],
)
def test_discovers_each_era(home, dirname, filename, kind):
    make(home / dirname, filename, "{gateway: {port: 18789}}")
    found = discover(environ=env_for(home))
    assert found.kind == kind
    assert found.state_dir == home / dirname
    assert found.config_path == home / dirname / filename
    assert found.config == {"gateway": {"port": 18789}}


def test_openclaw_wins_over_legacy_dirs(home):
    make(home / ".clawdbot", "clawdbot.json")
    make(home / ".openclaw", "openclaw.json")
    assert discover(environ=env_for(home)).kind == "openclaw"


def test_clawdbot_wins_over_moltbot(home):
    make(home / ".moltbot", "moltbot.json")
    make(home / ".clawdbot", "clawdbot.json")
    assert discover(environ=env_for(home)).kind == "clawdbot"


def test_state_dir_without_config_file_is_still_an_install(home):
    make(home / ".openclaw")
    found = discover(environ=env_for(home))
    assert found.kind == "openclaw"
    assert found.config == {}
    assert found.config_path is None


def test_nothing_found_returns_none(home):
    assert discover(environ=env_for(home)) is None


def test_openclaw_config_path_env_takes_priority(home, tmp_path):
    make(home / ".openclaw", "openclaw.json")
    custom = make(tmp_path / "elsewhere", "custom.json5", '{gateway: {bind: "lan"}}')
    found = discover(environ=env_for(home, OPENCLAW_CONFIG_PATH=str(custom / "custom.json5")))
    assert found.config_path == custom / "custom.json5"
    assert found.kind == "openclaw"
    assert found.config["gateway"]["bind"] == "lan"


def test_openclaw_state_dir_env(home, tmp_path):
    state = make(tmp_path / "state")
    found = discover(environ=env_for(home, OPENCLAW_STATE_DIR=str(state)))
    assert found.kind == "openclaw"
    assert found.state_dir == state


def test_clawdbot_state_dir_env(home, tmp_path):
    state = make(tmp_path / "cb", "clawdbot.json")
    found = discover(environ=env_for(home, CLAWDBOT_STATE_DIR=str(state)))
    assert found.kind == "clawdbot"


def test_state_dir_env_pointing_nowhere_stops_the_search(home, tmp_path):
    # The platform would use that directory, not ~/.clawdbot, so neither do we.
    make(home / ".clawdbot", "clawdbot.json")
    assert discover(environ=env_for(home, OPENCLAW_STATE_DIR=str(tmp_path / "missing"))) is None


def test_missing_config_path_env_means_defaults_not_another_install(home, tmp_path):
    make(home / ".openclaw", "openclaw.json", '{ gateway: { bind: "lan" } }')
    missing = tmp_path / "elsewhere" / "openclaw.json"
    found = discover(environ=env_for(home, OPENCLAW_CONFIG_PATH=str(missing)))
    assert found.kind == "openclaw"
    assert found.config_path == missing
    assert found.config == {}
    assert found.config_error is None


def test_config_path_env_keeps_the_real_state_dir(home, tmp_path):
    config = make(tmp_path / "configs", "openclaw.json") / "openclaw.json"
    make(home / ".openclaw")
    found = discover(environ=env_for(home, OPENCLAW_CONFIG_PATH=str(config)))
    assert found.config_path == config
    assert found.state_dir == home / ".openclaw"

    state = make(tmp_path / "state")
    found = discover(
        environ=env_for(home, OPENCLAW_CONFIG_PATH=str(config), OPENCLAW_STATE_DIR=str(state))
    )
    assert found.state_dir == state


def test_explicit_path_to_a_file_uses_its_folder(home, tmp_path):
    config = make(tmp_path / "copy", "openclaw.json") / "openclaw.json"
    assert discover(str(config), environ=env_for(home)).state_dir == tmp_path / "copy"


def test_moltbot_env_overrides(home, tmp_path):
    state = make(tmp_path / "mb", "moltbot.json")
    found = discover(environ=env_for(home, MOLTBOT_STATE_DIR=str(state)))
    assert (found.kind, found.state_dir) == ("moltbot", state)

    config = make(tmp_path / "cfg", "moltbot.json") / "moltbot.json"
    found = discover(environ=env_for(home, MOLTBOT_CONFIG_PATH=str(config)))
    assert found.kind == "moltbot"
    assert found.state_dir == home / ".clawdbot"  # Moltbot's default unless only ~/.moltbot exists


def test_clawdbot_config_path_with_a_moltbot_file(home, tmp_path):
    config = make(tmp_path / "cfg", "moltbot.json") / "moltbot.json"
    found = discover(environ=env_for(home, CLAWDBOT_CONFIG_PATH=str(config)))
    assert found.kind == "moltbot"


def test_moltbot_state_dir_default_prefers_moltbot_only_when_clawdbot_absent(home, tmp_path):
    config = make(tmp_path / "cfg", "moltbot.json") / "moltbot.json"
    make(home / ".moltbot")
    found = discover(environ=env_for(home, MOLTBOT_CONFIG_PATH=str(config)))
    assert found.state_dir == home / ".moltbot"


def test_tilde_in_env_uses_fake_home(home):
    make(home / "custom", "openclaw.json")
    found = discover(environ=env_for(home, OPENCLAW_STATE_DIR="~/custom"))
    assert found.state_dir == home / "custom"


def test_searched_locations_order(home):
    env = env_for(home, OPENCLAW_STATE_DIR="/a", CLAWDBOT_CONFIG_PATH="/b/clawdbot.json")
    assert searched_locations(env) == [
        Path("/a"),
        home / ".openclaw",
        Path("/b/clawdbot.json"),
        home / ".clawdbot",
        home / ".moltbot",
        home / ".moldbot",
    ]


# Explicit paths


def test_path_to_config_file(home, tmp_path):
    make(tmp_path / "backup", "clawdbot.json", "{}")
    found = discover(str(tmp_path / "backup" / "clawdbot.json"), env_for(home))
    assert found.kind == "clawdbot"
    assert found.state_dir == tmp_path / "backup"


def test_path_to_directory(home, tmp_path):
    make(tmp_path / "backup", "openclaw.json", "{}")
    assert discover(str(tmp_path / "backup"), env_for(home)).kind == "openclaw"


def test_path_missing_returns_none(home, tmp_path):
    assert discover(str(tmp_path / "nope"), env_for(home)) is None


def test_directory_with_only_config_yaml_is_legacy(home, tmp_path):
    make(tmp_path / "old", "config.yaml", "gateway:\n  host: 0.0.0.0\n")
    found = load_install(tmp_path / "old", env_for(home))
    assert found.kind == "legacy-yaml"
    assert found.config == {"gateway": {"host": "0.0.0.0"}}


def test_json_config_wins_over_config_yaml(home, tmp_path):
    d = make(tmp_path / "mixed", "config.yaml", "a: 1\n")
    (d / "openclaw.json").write_text("{}")
    assert load_install(d, env_for(home)).kind == "openclaw"


def test_unrecognized_empty_directory_keeps_v01_behavior(home, tmp_path):
    found = load_install(make(tmp_path / "random"), env_for(home))
    assert found.kind == "legacy-yaml"
    assert found.config is None


def test_named_state_dir_passed_explicitly(home, tmp_path):
    found = load_install(make(tmp_path / ".clawdbot"), env_for(home))
    assert found.kind == "clawdbot"
    assert found.config == {}


# JSON5 parsing


def test_json5_comments_trailing_commas_and_unquoted_keys(home):
    text = """
    // main config
    {
      gateway: {
        bind: 'lan', /* inline */
        port: 18789,
      },
    }
    """
    make(home / ".openclaw", "openclaw.json", text)
    assert discover(environ=env_for(home)).config == {"gateway": {"bind": "lan", "port": 18789}}


def test_malformed_json5_sets_error_and_does_not_raise(home):
    make(home / ".openclaw", "openclaw.json", "{ gateway: { bind: ")
    found = discover(environ=env_for(home))
    assert found.config is None
    assert "openclaw.json" in found.config_error


def test_non_object_root_is_an_error(home):
    make(home / ".openclaw", "openclaw.json", "[1, 2]")
    found = discover(environ=env_for(home))
    assert found.config is None
    assert found.config_error


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX non-root")
def test_unreadable_config_sets_error(home):
    d = make(home / ".openclaw", "openclaw.json", "{}")
    os.chmod(d / "openclaw.json", 0)
    try:
        found = discover(environ=env_for(home))
        assert found.config is None
        assert "Could not read" in found.config_error
    finally:
        os.chmod(d / "openclaw.json", 0o600)


# .env


def test_dotenv_parsing_and_process_env_wins(home):
    d = make(home / ".openclaw", "openclaw.json")
    (d / ".env").write_text(
        "# comment\n\nexport OPENCLAW_GATEWAY_TOKEN='from-file'\nANTHROPIC_API_KEY=\"sk\"\n"
        "PLAIN=value with spaces\nnot a line\nSHARED=file\n"
    )
    found = discover(environ=env_for(home, SHARED="process"))
    assert found.env["OPENCLAW_GATEWAY_TOKEN"] == "from-file"
    assert found.env["ANTHROPIC_API_KEY"] == "sk"
    assert found.env["PLAIN"] == "value with spaces"
    assert found.env["SHARED"] == "process"
    assert "not a line" not in found.env


# Gateway auth


@pytest.mark.parametrize(
    "kind,expected",
    [("clawdbot", "none"), ("moltbot", "token"), ("openclaw", "token")],
)
def test_default_auth_mode_by_era(kind, expected):
    assert resolve_gateway_auth(install_with(kind)).mode == expected


def test_explicit_mode_wins():
    auth = resolve_gateway_auth(
        install_with(config={"gateway": {"auth": {"mode": "none", "token": "abc"}}})
    )
    assert auth.mode == "none"
    assert auth.token == "abc"


def test_trusted_proxy_passes_through():
    cfg = {"gateway": {"auth": {"mode": "trusted-proxy", "trustedProxy": {"userHeader": "x"}}}}
    assert resolve_gateway_auth(install_with(config=cfg)).mode == "trusted-proxy"


def test_unknown_mode_is_ignored():
    cfg = {"gateway": {"auth": {"mode": "bogus", "token": "t"}}}
    assert resolve_gateway_auth(install_with(config=cfg)).mode == "token"


def test_plaintext_token_in_config():
    auth = resolve_gateway_auth(install_with(config={"gateway": {"auth": {"token": " abc "}}}))
    assert (auth.mode, auth.token, auth.token_source) == ("token", "abc", "config")


def test_password_implies_password_mode():
    cfg = {"gateway": {"auth": {"token": "t", "password": "p"}}}
    auth = resolve_gateway_auth(install_with(config=cfg))
    assert (auth.mode, auth.password, auth.password_source) == ("password", "p", "config")


def test_env_reference_resolves_from_env():
    cfg = {"gateway": {"auth": {"token": "${MY_TOKEN}"}}}
    auth = resolve_gateway_auth(install_with(config=cfg, env={"MY_TOKEN": "secret"}))
    assert (auth.token, auth.token_source) == ("secret", "env")


def test_unresolved_env_reference_still_counts_as_configured():
    cfg = {"gateway": {"auth": {"token": "${MY_TOKEN}"}}}
    auth = resolve_gateway_auth(install_with("clawdbot", config=cfg))
    assert (auth.mode, auth.token, auth.token_source) == ("token", None, "env")


def test_secretref_object_is_not_plaintext():
    cfg = {"gateway": {"auth": {"password": {"source": "env", "id": "GW_PASS"}}}}
    auth = resolve_gateway_auth(install_with("clawdbot", config=cfg))
    assert (auth.mode, auth.password, auth.password_source) == ("password", None, "secretref")


def test_blank_config_token_falls_back_to_env():
    cfg = {"gateway": {"auth": {"token": "  "}}}
    auth = resolve_gateway_auth(
        install_with(config=cfg, env={"OPENCLAW_GATEWAY_TOKEN": "from-env"})
    )
    assert (auth.token, auth.token_source) == ("from-env", "env")


@pytest.mark.parametrize(
    "kind,var,counts",
    [
        ("openclaw", "OPENCLAW_GATEWAY_TOKEN", True),
        ("openclaw", "CLAWDBOT_GATEWAY_TOKEN", False),
        ("moltbot", "OPENCLAW_GATEWAY_TOKEN", False),
        ("moltbot", "CLAWDBOT_GATEWAY_TOKEN", True),
        ("clawdbot", "CLAWDBOT_GATEWAY_TOKEN", True),
        ("clawdbot", "OPENCLAW_GATEWAY_TOKEN", False),
    ],
)
def test_env_token_names_by_era(kind, var, counts):
    auth = resolve_gateway_auth(install_with(kind, env={var: "t"}))
    assert (auth.token_source == "env") is counts


def test_env_password_for_clawdbot():
    auth = resolve_gateway_auth(install_with("clawdbot", env={"CLAWDBOT_GATEWAY_PASSWORD": "p"}))
    assert (auth.mode, auth.password_source) == ("password", "env")


def test_auth_from_dotenv_file(home):
    d = make(home / ".clawdbot", "clawdbot.json")
    (d / ".env").write_text("CLAWDBOT_GATEWAY_TOKEN=abc\n")
    auth = resolve_gateway_auth(discover(environ=env_for(home)))
    assert (auth.mode, auth.token_source) == ("token", "env")


def test_auth_handles_missing_or_malformed_sections():
    for config in ({"gateway": None}, {"gateway": {"auth": "x"}}, {}):
        assert resolve_gateway_auth(install_with("clawdbot", config=config)).mode == "none"
    broken = install_with("openclaw")
    broken.config = None
    assert resolve_gateway_auth(broken).mode == "token"


def test_legacy_yaml_auth_is_none():
    assert resolve_gateway_auth(install_with("legacy-yaml")).mode == "none"


# Workspace


def test_workspace_from_config_expands_home(home):
    cfg = {"agents": {"defaults": {"workspace": "~/projects/agent"}}}
    found = install_with(config=cfg, env=env_for(home))
    assert workspace_dir(found) == home / "projects" / "agent"


@pytest.mark.parametrize("kind", ["clawdbot", "moltbot", "legacy-yaml"])
def test_workspace_default_before_openclaw(home, kind):
    assert workspace_dir(install_with(kind, env=env_for(home))) == home / "clawd"


def test_workspace_default_openclaw(tmp_path):
    found = install_with(state_dir=tmp_path / ".openclaw", env={"HOME": str(tmp_path)})
    assert workspace_dir(found) == tmp_path / ".openclaw" / "workspace"


def test_workspace_openclaw_env_override(tmp_path):
    found = install_with(env={"OPENCLAW_WORKSPACE_DIR": str(tmp_path / "ws")})
    assert workspace_dir(found) == tmp_path / "ws"


# Logs


@pytest.fixture
def log_dirs(tmp_path, monkeypatch):
    dirs = {
        "openclaw": (tmp_path / "tmp-openclaw", "openclaw"),
        "moltbot": (tmp_path / "tmp-clawdbot", "clawdbot"),
        "clawdbot": (tmp_path / "tmp-clawdbot", "clawdbot"),
        "legacy-yaml": (tmp_path / "tmp-clawdbot", "clawdbot"),
    }
    monkeypatch.setattr(inst, "DEFAULT_LOG_DIRS", dirs)
    return dirs


def test_default_logs_per_era(tmp_path, log_dirs):
    for log_dir, prefix in log_dirs.values():
        log_dir.mkdir(exist_ok=True)
        (log_dir / f"{prefix}-2026-01-27.log").write_text("x")
        (log_dir / f"{prefix}.log").write_text("x")
        (log_dir / "other.txt").write_text("x")

    openclaw = log_paths(install_with("openclaw", state_dir=tmp_path / "s"))
    assert [p.name for p in openclaw] == ["openclaw-2026-01-27.log", "openclaw.log"]
    clawdbot = log_paths(install_with("clawdbot", state_dir=tmp_path / "s"))
    assert [p.name for p in clawdbot] == ["clawdbot-2026-01-27.log", "clawdbot.log"]


def test_configured_log_file_replaces_default(tmp_path, log_dirs, home):
    log_dir, prefix = log_dirs["openclaw"]
    log_dir.mkdir()
    (log_dir / f"{prefix}.log").write_text("x")
    custom = home / "logs" / "gw.log"
    custom.parent.mkdir()
    custom.write_text("x")
    cfg = {"logging": {"file": "~/logs/gw.log"}}
    found = install_with(config=cfg, env=env_for(home), state_dir=tmp_path / "s")
    assert log_paths(found) == [custom]


def test_service_logs_under_state_dir_and_missing_files_skipped(tmp_path, log_dirs):
    state = tmp_path / ".clawdbot"
    (state / "logs").mkdir(parents=True)
    (state / "logs" / "gateway.log").write_text("x")
    cfg = {"logging": {"file": str(tmp_path / "missing.log")}}
    found = install_with("clawdbot", config=cfg, state_dir=state)
    assert log_paths(found) == [state / "logs" / "gateway.log"]


def test_no_logs_anywhere(tmp_path, log_dirs):
    assert log_paths(install_with(state_dir=tmp_path / "empty")) == []


@pytest.mark.parametrize(
    ("value", "env", "expected", "source"),
    [
        ("${TOK}", {"TOK": "abc"}, "abc", "env"),
        ("prefix-${TOK}", {"TOK": "abc"}, "prefix-abc", "env"),
        ("prefix-${TOK}", {}, None, "env"),
        ("$${TOK}", {"TOK": "abc"}, "${TOK}", "config"),
        ("${tok}", {"tok": "abc"}, "${tok}", "config"),  # lowercase is not a reference
        ("plain", {}, "plain", "config"),
    ],
)
def test_env_substitution_rules(value, env, expected, source):
    auth = resolve_gateway_auth(
        install_with("openclaw", {"gateway": {"auth": {"token": value}}}, env)
    )
    assert (auth.token, auth.token_source) == (expected, source)


def test_moltbot_default_logs(home, tmp_path, monkeypatch):
    logs = tmp_path / "tmp-moltbot"
    logs.mkdir()
    (logs / "moltbot-2026-01-28.log").write_text("x")
    (logs / "clawdbot-2026-01-20.log").write_text("x")
    monkeypatch.setitem(inst.DEFAULT_LOG_DIRS, "moltbot", (logs, "moltbot"))
    found = inst.log_paths(install_with("moltbot", {}, state_dir=tmp_path / "none"))
    assert [p.name for p in found] == ["moltbot-2026-01-28.log"]
    assert inst.DEFAULT_LOG_DIRS["clawdbot"][0] == Path("/tmp/clawdbot")


def test_auth_profile_paths(tmp_path):
    for agent in ("main", "work"):
        make(tmp_path / "agents" / agent / "agent", "auth-profiles.json")
    make(tmp_path / "agents" / "empty" / "agent")
    found = inst.auth_profile_paths(install_with("openclaw", {}, state_dir=tmp_path))
    assert [p.parent.parent.name for p in found] == ["main", "work"]
    assert inst.auth_profile_paths(install_with("legacy-yaml", {}, state_dir=tmp_path)) == []


def test_searched_locations_include_moltbot_env(home):
    env = env_for(home, MOLTBOT_STATE_DIR="/m", CLAWDBOT_STATE_DIR="/c")
    places = searched_locations(env)
    assert places.index(Path("/m")) < places.index(Path("/c"))
