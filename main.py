#!/usr/bin/env python3
"""Convenience entry point: ``python main.py analyze sample_logs/auth.log``.

Equivalent to ``python -m analyzer``; see ``analyzer/cli.py``.
"""

from analyzer.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
