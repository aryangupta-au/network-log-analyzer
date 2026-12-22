"""Configuration file support (TOML or JSON).

One :class:`AppConfig` carries everything the CLI and the API need:
detector thresholds, the source-IP allowlist, per-rule severity
weights, SQLite storage settings and API bind settings.  See
``config.example.toml`` / ``config.example.json`` in the project root
for the annotated shape::

    [detectors]
    brute_force_threshold = 5
    business_start_hour = 6

    [allowlist]
    ips = ["192.168.1.0/24", "203.0.113.10"]

    [severity_weights]
    brute_force = 1.2        # scale that rule's 0-100 score
    off_hours_login = 0.5

    [storage]
    database_path = "network-log-analyser.db"
    retention_days = 90

    [api]
    host = "127.0.0.1"
    port = 8000
    max_upload_bytes = 5242880

Precedence, lowest to highest: built-in defaults, config file,
environment variables (``ANALYZER_DB``, ``ANALYZER_HOST``,
``ANALYZER_PORT``), then explicit CLI flags.  ``ANALYZER_CONFIG``
points at a config file when ``--config`` is not given.

Validation is strict on purpose: unknown keys, out-of-range values and
malformed CIDRs raise :class:`ConfigError` naming the offending key,
because a silently ignored typo in a security tool's config is worse
than a loud failure.  No secrets belong in this file -- there are no
credentials anywhere in the toolkit.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any, Mapping, Optional

from .detectors import ALL_RULE_IDS, DetectorConfig

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised via fallback tests
    tomllib = None  # type: ignore[assignment]


class ConfigError(ValueError):
    """Raised for any invalid configuration file or value."""


_DETECTOR_FIELDS = {f.name for f in fields(DetectorConfig)} - {
    "allowlisted_ips", "severity_weights",
}
_SECTIONS = {"detectors", "allowlist", "severity_weights", "storage", "api"}


@dataclass
class AppConfig:
    """Whole-application configuration (CLI + API + storage)."""

    detector: DetectorConfig = field(default_factory=DetectorConfig)
    allowlisted_ips: tuple = ()
    severity_weights: dict = field(default_factory=dict)
    database_path: Optional[str] = None
    retention_days: Optional[int] = None  # None = keep everything
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    max_upload_bytes: int = 5 * 1024 * 1024

    def detector_config(self) -> DetectorConfig:
        """Detector thresholds merged with allowlist/weights policy."""
        return replace(
            self.detector,
            allowlisted_ips=tuple(self.allowlisted_ips),
            severity_weights=dict(self.severity_weights),
        )

    def validate(self) -> "AppConfig":
        """Check every value; raise ConfigError naming the bad key."""
        d = self.detector
        positive = (
            "brute_force_threshold", "brute_force_window_minutes",
            "port_scan_threshold", "port_scan_window_minutes",
            "success_after_failures", "success_after_window_minutes",
            "impossible_travel_window_minutes", "dns_tunnel_min_label_length",
            "dns_tunnel_min_queries", "rare_user_agent_min_requests",
            "failed_sudo_threshold", "failed_sudo_window_minutes",
            "account_enumeration_threshold",
            "account_enumeration_window_minutes",
        )
        for name in positive:
            value = getattr(d, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ConfigError(f"detectors.{name} must be a positive "
                                  f"integer, got {value!r}")
        if (not isinstance(d.rare_user_agent_max_count, int)
                or d.rare_user_agent_max_count < 0):
            raise ConfigError("detectors.rare_user_agent_max_count must be "
                              f"a non-negative integer, got "
                              f"{d.rare_user_agent_max_count!r}")
        for name in ("business_start_hour", "business_end_hour"):
            value = getattr(d, name)
            if not isinstance(value, int) or not 0 <= value <= 23:
                raise ConfigError(f"detectors.{name} must be an hour "
                                  f"0-23, got {value!r}")
        for entry in self.allowlisted_ips:
            try:
                ipaddress.ip_network(str(entry), strict=False)
            except ValueError:
                raise ConfigError(
                    f"allowlist.ips entry {entry!r} is not a valid IP "
                    f"address or CIDR range") from None
        for rule_id, weight in self.severity_weights.items():
            if rule_id not in ALL_RULE_IDS:
                raise ConfigError(
                    f"severity_weights.{rule_id} is not a known rule; "
                    f"expected one of {', '.join(ALL_RULE_IDS)}")
            if (not isinstance(weight, (int, float))
                    or isinstance(weight, bool) or not 0 <= weight <= 3):
                raise ConfigError(
                    f"severity_weights.{rule_id} must be a number "
                    f"between 0 and 3, got {weight!r}")
        if self.retention_days is not None and (
                not isinstance(self.retention_days, int)
                or self.retention_days < 1):
            raise ConfigError("storage.retention_days must be a positive "
                              f"integer, got {self.retention_days!r}")
        if not isinstance(self.api_port, int) or not 1 <= self.api_port <= 65535:
            raise ConfigError(f"api.port must be 1-65535, got {self.api_port!r}")
        if not isinstance(self.max_upload_bytes, int) or self.max_upload_bytes < 1024:
            raise ConfigError("api.max_upload_bytes must be at least 1024, "
                              f"got {self.max_upload_bytes!r}")
        if not str(self.api_host).strip():
            raise ConfigError("api.host must not be empty")
        return self


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

def _require_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where} must be a table/object, got {value!r}")
    return value


def config_from_dict(data: Mapping[str, Any]) -> AppConfig:
    """Build (and validate) an AppConfig from parsed TOML/JSON data."""
    data = _require_mapping(data, "config root")
    unknown = set(data) - _SECTIONS - _DETECTOR_FIELDS
    if unknown:
        raise ConfigError(
            f"unknown config key(s): {', '.join(sorted(unknown))}; "
            f"expected sections {', '.join(sorted(_SECTIONS))}")

    # Detector thresholds: [detectors] table, with flat top-level
    # detector keys accepted as a convenience.
    detector_values: dict[str, Any] = {
        key: data[key] for key in _DETECTOR_FIELDS if key in data
    }
    if "detectors" in data:
        table = _require_mapping(data["detectors"], "detectors")
        bad = set(table) - _DETECTOR_FIELDS
        if bad:
            raise ConfigError(
                f"unknown detectors key(s): {', '.join(sorted(bad))}")
        detector_values.update(table)
    try:
        detector = DetectorConfig(**detector_values)
    except TypeError as exc:  # pragma: no cover - guarded above
        raise ConfigError(str(exc)) from None

    allowlisted: tuple = ()
    if "allowlist" in data:
        table = _require_mapping(data["allowlist"], "allowlist")
        bad = set(table) - {"ips"}
        if bad:
            raise ConfigError(f"unknown allowlist key(s): {', '.join(sorted(bad))}")
        ips = table.get("ips", [])
        if not isinstance(ips, (list, tuple)) or not all(
                isinstance(ip, str) for ip in ips):
            raise ConfigError("allowlist.ips must be a list of IP/CIDR strings")
        allowlisted = tuple(ips)

    weights: dict[str, float] = {}
    if "severity_weights" in data:
        table = _require_mapping(data["severity_weights"], "severity_weights")
        weights = {str(k): v for k, v in table.items()}

    config = AppConfig(detector=detector, allowlisted_ips=allowlisted,
                       severity_weights=weights)

    if "storage" in data:
        table = _require_mapping(data["storage"], "storage")
        bad = set(table) - {"database_path", "retention_days"}
        if bad:
            raise ConfigError(f"unknown storage key(s): {', '.join(sorted(bad))}")
        if table.get("database_path") is not None:
            config.database_path = str(table["database_path"])
        if table.get("retention_days") is not None:
            config.retention_days = table["retention_days"]

    if "api" in data:
        table = _require_mapping(data["api"], "api")
        bad = set(table) - {"host", "port", "max_upload_bytes"}
        if bad:
            raise ConfigError(f"unknown api key(s): {', '.join(sorted(bad))}")
        if table.get("host") is not None:
            config.api_host = str(table["host"])
        if table.get("port") is not None:
            config.api_port = table["port"]
        if table.get("max_upload_bytes") is not None:
            config.max_upload_bytes = table["max_upload_bytes"]

    return config.validate()


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal TOML subset parser for Python 3.10 (no ``tomllib``).

    Supports exactly what our config files use: ``[section]`` headers,
    string / integer / float / boolean scalars, and arrays of scalars.
    Anything fancier raises ConfigError rather than mis-parsing.
    """
    root: dict[str, Any] = {}
    current = root
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        # Strip comments that are not inside a quoted string.
        if "#" in line:
            in_string = False
            for index, char in enumerate(line):
                if char == '"':
                    in_string = not in_string
                elif char == "#" and not in_string:
                    line = line[:index].strip()
                    break
        if not line:
            continue
        section = re.fullmatch(r"\[([A-Za-z0-9_.-]+)\]", line)
        if section:
            current = root
            for part in section.group(1).split("."):
                current = current.setdefault(part, {})
            continue
        pair = re.fullmatch(r"([A-Za-z0-9_-]+)\s*=\s*(.+)", line)
        if not pair:
            raise ConfigError(f"could not parse TOML line {lineno}: {raw_line!r}")
        key, raw_value = pair.group(1), pair.group(2).strip()
        current[key] = _toml_scalar(raw_value, lineno)
    return root


def _toml_scalar(raw: str, lineno: int) -> Any:
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_toml_scalar(part.strip(), lineno)
                for part in _split_array(inner)]
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    if raw in ("true", "false"):
        return raw == "true"
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        return float(raw)
    except ValueError:
        raise ConfigError(
            f"unsupported TOML value on line {lineno}: {raw!r}") from None


def _split_array(inner: str) -> list[str]:
    parts, depth, in_string, start = [], 0, False, 0
    for index, char in enumerate(inner):
        if char == '"':
            in_string = not in_string
        elif not in_string and char == "[":
            depth += 1
        elif not in_string and char == "]":
            depth -= 1
        elif not in_string and depth == 0 and char == ",":
            parts.append(inner[start:index])
            start = index + 1
    parts.append(inner[start:])
    return [part for part in (p.strip() for p in parts) if part]


def load_config(path: str | Path) -> AppConfig:
    """Load a ``.toml`` or ``.json`` config file (by extension)."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(text)
        elif suffix == ".toml":
            data = (tomllib.loads(text) if tomllib is not None
                    else _parse_toml_fallback(text))
        else:
            raise ConfigError(
                f"unsupported config format {suffix!r}; use .toml or .json")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {path}: {exc}") from None
    except Exception as exc:  # tomllib.TOMLDecodeError and friends
        if isinstance(exc, ConfigError):
            raise
        raise ConfigError(f"invalid TOML in {path}: {exc}") from None
    return config_from_dict(data)


def apply_env_overrides(config: AppConfig,
                        environ: Optional[Mapping[str, str]] = None) -> AppConfig:
    """Apply ANALYZER_DB / ANALYZER_HOST / ANALYZER_PORT overrides."""
    environ = os.environ if environ is None else environ
    if environ.get("ANALYZER_DB"):
        config.database_path = environ["ANALYZER_DB"]
    if environ.get("ANALYZER_HOST"):
        config.api_host = environ["ANALYZER_HOST"]
    if environ.get("ANALYZER_PORT"):
        try:
            config.api_port = int(environ["ANALYZER_PORT"])
        except ValueError:
            raise ConfigError(
                f"ANALYZER_PORT must be an integer, got "
                f"{environ['ANALYZER_PORT']!r}") from None
    return config.validate()


def resolve_config(path: Optional[str] = None,
                   environ: Optional[Mapping[str, str]] = None) -> AppConfig:
    """Config file (explicit path or $ANALYZER_CONFIG) plus env overrides."""
    environ = os.environ if environ is None else environ
    chosen = path or environ.get("ANALYZER_CONFIG")
    config = load_config(chosen) if chosen else AppConfig()
    return apply_env_overrides(config, environ)
