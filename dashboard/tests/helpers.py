# tests/helpers.py
"""
Shared helpers of the dashboard tests. Import this module first: it also makes the
modules of the dashboard importable.

Some tests compare the analysis with web recordings that are not part of this
repository, because they are large and personal. They are skipped, unless the
environment variable DASHBOARD_RECORDINGS names a folder that has them.
"""

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FOLDERS = [ROOT / "captures", ROOT.parent / "captures",
           Path(os.environ.get("DASHBOARD_RECORDINGS", ROOT / "captures"))]


def capture_path(name: str) -> Path:
    """The path of a capture; skips the test if the file is not here."""
    for folder in FOLDERS:
        if (folder / name).exists():
            return folder / name
    pytest.skip(f"{name} is not in this repository")
