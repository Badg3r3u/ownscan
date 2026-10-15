"""Regexes and filename helpers for local secret / config-smell detection."""

from __future__ import annotations

import re
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "venv",
        ".venv",
        "dist",
        "__pycache__",
        ".tox",
        "site-packages",
    }
)

MAX_FILE_BYTES = 1_048_576

AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
GITHUB_PAT = re.compile(r"\b(?:ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b")
SLACK_TOKEN = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
PEM_HEADER = re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----")
_SECRET_NAME = re.compile(r"(?i)(?:SECRET|PASSWORD|API_KEY|TOKEN)")
DEBUG_TRUE = re.compile(r"(?i)\bdebug\s*[=:]\s*true\b")
CORS_WILDCARD = re.compile(r"""(?i)access-control-allow-origin[\s"':=,]+\*""")
_USER_INSTRUCTION = re.compile(r"(?i)^USER\s+(\S+)")

_ENV_SKIP = frozenset({".env.example", ".env.sample", ".env.template"})

_CONFIG_NAMES = frozenset(
    {
        "settings.py",
        "config.py",
        "conf.py",
        "configuration.py",
        "config.yml",
        "config.yaml",
        "config.json",
        "config.toml",
        "config.ini",
        "config.cfg",
        "settings.yml",
        "settings.yaml",
        "settings.json",
        "settings.ini",
        "settings.toml",
        "appsettings.json",
        "application.yml",
        "application.yaml",
        "application.properties",
        "app.cfg",
        "app.ini",
        "app.toml",
        "web.config",
    }
)

_CONFIG_SUFFIXES = (".yml", ".yaml", ".ini", ".cfg", ".toml", ".properties")


def is_skipped_dir(name: str) -> bool:
    return name in SKIP_DIRS


def is_dockerfile(path: Path) -> bool:
    name = path.name
    lower = name.lower()
    return name == "Dockerfile" or name.startswith("Dockerfile.") or lower.endswith(".dockerfile")


def is_env_file(path: Path) -> bool:
    """True for committed dotenv files; example/sample templates are ignored."""
    name = path.name
    if name in _ENV_SKIP:
        return False
    return name == ".env" or name.startswith(".env.")


def is_config_file(path: Path) -> bool:
    name = path.name.lower()
    if name in _CONFIG_NAMES:
        return True
    if name.endswith(_CONFIG_SUFFIXES) and any(
        token in name for token in ("config", "setting", "conf", "application")
    ):
        return True
    return False


def env_assignment_value(line: str) -> str | None:
    """Return the assigned value if this looks like a SECRET/PASSWORD/API_KEY/TOKEN line.

    Ignores Python/code assignments (spaced `=`, function calls, constructors) so
    detector source and normal application code do not false-positive as dotenv secrets.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.lower().startswith("export "):
        stripped = stripped[7:].lstrip()
    if "=" not in stripped:
        return None
    # Dotenv-style keys are a single identifier with no spaces around `=`.
    # `NAME = expr` and `def foo(x=1)` are code, not env files.
    key, sep, value = stripped.partition("=")
    if sep != "=" or key.endswith(" ") or value.startswith(" "):
        return None
    key = key.strip().strip('"').strip("'")
    value = value.strip()
    if not key or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        return None
    if not _SECRET_NAME.search(key):
        return None
    if value.startswith("#"):
        return None
    if " #" in value:
        value = value[: value.index(" #")].rstrip()
    if (len(value) >= 2) and (
        (value[0] == value[-1] == '"') or (value[0] == value[-1] == "'")
    ):
        value = value[1:-1]
    if not value:
        return None
    # Credential literals, not code expressions.
    if "(" in value or value.startswith(("[", "{", "re.", "froz")):
        return None
    return value


def dockerfile_user(line: str) -> str | None:
    """Return the USER argument if this instruction is a USER line, else None."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    match = _USER_INSTRUCTION.match(stripped)
    if not match:
        return None
    return match.group(1)
