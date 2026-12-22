"""Security Log Analysis & Threat Detection toolkit.

Parses Linux auth.log, Apache combined access logs and Windows-style
event log text exports into a normalised event model, runs detection
rules over them, and produces terminal, JSON and standalone HTML reports.
Standard library only.
"""

from .detectors import DetectorConfig, run_all_detectors
from .models import Event, Finding
from .parsers import parse_file, parse_files, parse_lines
from .report import build_report, summarise

__version__ = "1.0.0"
__all__ = [
    "DetectorConfig", "Event", "Finding", "build_report", "parse_file",
    "parse_files", "parse_lines", "run_all_detectors", "summarise",
    "__version__",
]
