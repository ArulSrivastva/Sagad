"""Ensure local pytest runs load sagad.pytest_plugin even without editable install."""

from __future__ import annotations

import sys
from pathlib import Path

SDK_SRC = str(Path(__file__).resolve().parents[1] / "src")
if SDK_SRC not in sys.path:
    sys.path.insert(0, SDK_SRC)

pytest_plugins = ["sagad.pytest_plugin"]
