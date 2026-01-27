import os
import stat
from pathlib import Path
from typing import Optional, Tuple
import yaml
import json


DEFAULT_PATHS = {
    "config": "~/.clawdbot/config.yaml",
    "credentials": "~/.clawdbot/credentials.json",
    "state": "~/.clawdbot/state.json",
    "logs": "~/.clawdbot/logs/",
    "memory": "~/clawd/memory/",
}


def expand_path(path: str) -> Path:
    return Path(os.path.expanduser(path))


def get_clawdbot_path(base_path: Optional[str] = None) -> Path:
    if base_path:
        return expand_path(base_path)
    return expand_path("~/.clawdbot")


def load_yaml_config(path: Path) -> Optional[dict]:
    try:
        if path.exists():
            with open(path, "r") as f:
                return yaml.safe_load(f) or {}
    except Exception:
        pass
    return None


def load_json_config(path: Path) -> Optional[dict]:
    try:
        if path.exists():
            with open(path, "r") as f:
                return json.load(f)
    except Exception:
        pass
    return None


def check_file_permissions(path: Path) -> Tuple[bool, str]:
    try:
        mode = os.stat(path).st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            return False, oct(mode)[-3:]
        return True, oct(mode)[-3:]
    except Exception:
        return True, "000"


def check_directory_permissions(path: Path) -> Tuple[bool, str, list]:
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
    except Exception:
        return True, "000", []


def read_file_content(path: Path) -> Optional[str]:
    try:
        if path.exists():
            with open(path, "r") as f:
                return f.read()
    except Exception:
        pass
    return None
