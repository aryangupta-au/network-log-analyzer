"""Security Log Analysis & Threat Detection toolkit.

Parses Linux auth.log, Apache combined access logs and Windows-style
event log text exports into a normalised event model, runs ten
detection rules over them, and produces terminal, JSON and standalone
HTML reports.  Results can be stored in SQLite and served through a
REST API.  Standard library only.
"""

from .config import AppConfig, ConfigError, load_config
from .detectors import ALL_RULE_IDS, DetectorConfig, run_all_detectors
from .models import Event, Finding
from .parsers import parse_file, parse_files, parse_lines
from .report import build_report, summarise
from .storage import Storage

__version__ = "2.0.0"
__all__ = [
    "ALL_RULE_IDS", "AppConfig", "ConfigError", "DetectorConfig", "Event",
    "Finding", "Storage", "build_report", "load_config", "parse_file",
    "parse_files", "parse_lines", "run_all_detectors", "summarise",
    "__version__",
]
