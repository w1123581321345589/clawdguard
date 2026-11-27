import os
import stat
from pathlib import Path

import yaml


def expand_path(path: str) -> Path:
    return Path(os.path.expanduser(path))


def get_clawdbot_path(base_path: str | None = None) -> Path:
    if base_path:
        return expand_path(base_path)
    return expand_path("~/.clawdbot")


def load_yaml_config(path: Path) -> dict | None:
    try:
        if path.exists():
            with open(path) as f:
                data = yaml.safe_load(f) or {}
            return data if isinstance(data, dict) else None
    except (OSError, yaml.YAMLError):
        pass
    return None


def check_file_permissions(path: Path) -> tuple[bool, str]:
    try:
        mode = os.stat(path).st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            return False, oct(mode)[-3:]
        return True, oct(mode)[-3:]
    except OSError:
        return True, "000"


def check_directory_permissions(path: Path) -> tuple[bool, str, list]:
    insecure_files = []
    try:
        if not path.exists():
            return True, "000", []

        for item in path.iterdir():
            if item.is_file():
                is_secure, perms = check_file_permissions(item)
                if not is_secure:
                    insecure_files.append((str(item.name), perms))

        return len(insecure_files) == 0, "", insecure_files
    except OSError:
        return True, "000", []


def read_file_content(path: Path) -> str | None:
    try:
        if path.exists():
            with open(path) as f:
                return f.read()
    except (OSError, UnicodeDecodeError):
        pass
    return None
