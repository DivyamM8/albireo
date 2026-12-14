"""User configuration: ``~/.config/albireo/config.toml``.

Example::

    [organisation]
    domains = ["northwind-books.example", "northwind.example"]

    [authentication]
    trusted_authserv_ids = ["mx.northwind-books.example"]

    [rules]
    directory = "~/albireo-rules"   # extra rules; relative paths start at this file

Command-line options add to these lists; they never replace them.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from albireo.domains import normalize_domain
from albireo.errors import ConfigError

MAX_CONFIG_BYTES = 1024 * 1024
_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_SCHEMA: dict[str, set[str]] = {
    "organisation": {"domains"},
    "authentication": {"trusted_authserv_ids"},
    "rules": {"directory"},
}


@dataclass(frozen=True, slots=True)
class Config:
    org_domains: tuple[str, ...] = ()
    trusted_authserv_ids: tuple[str, ...] = ()
    rules_dir: Path | None = None
    source: str | None = None


def default_config_path() -> Path:
    """``$ALBIREO_CONFIG``, else ``$XDG_CONFIG_HOME/albireo/config.toml``, else ``~/.config``."""
    if env := os.environ.get("ALBIREO_CONFIG"):
        return Path(env)
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "albireo" / "config.toml"


def parse_org_domain(value: str) -> str:
    domain = normalize_domain(value)
    if not _DOMAIN.match(domain):
        raise ConfigError(f"not a valid domain: {value!r}")
    return domain


def load_config(path: Path | None = None) -> Config:
    """Load ``path`` (must exist), or the default file if present, else an empty config."""
    explicit = path is not None
    path = path or default_config_path()
    if not path.is_file():
        if explicit:
            raise ConfigError(f"config file not found: {path}")
        return Config()
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise ConfigError(f"config file is larger than {MAX_CONFIG_BYTES} bytes: {path}")
    try:
        data = tomllib.loads(path.read_text("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from None

    for section, value in data.items():
        if section not in _SCHEMA:
            raise ConfigError(f"{path}: unknown section [{section}]")
        if not isinstance(value, dict):
            raise ConfigError(f"{path}: [{section}] must be a table")
        for key in value:
            if key not in _SCHEMA[section]:
                raise ConfigError(f"{path}: unknown key {key!r} in [{section}]")

    def string_list(section: str, key: str) -> list[str]:
        value = data.get(section, {}).get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ConfigError(f"{path}: [{section}] {key} must be a list of strings")
        return value

    rules_dir = data.get("rules", {}).get("directory")
    if rules_dir is not None and not isinstance(rules_dir, str):
        raise ConfigError(f"{path}: [rules] directory must be a path")
    return Config(
        rules_dir=(path.parent / Path(rules_dir).expanduser()) if rules_dir else None,
        org_domains=tuple(parse_org_domain(d) for d in string_list("organisation", "domains")),
        trusted_authserv_ids=tuple(
            s.strip().lower() for s in string_list("authentication", "trusted_authserv_ids")
        ),
        source=str(path),
    )
