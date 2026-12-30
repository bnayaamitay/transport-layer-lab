# tests/test_readme.py
"""The README of the dashboard has every check and every mark that exists in the code."""

import pytest

from helpers import ROOT, transport
import checks

FIRST_CELLS = [line.split("|")[1] for line in (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("|")]


@pytest.mark.parametrize("name", checks.CHECKS)
def test_every_check_is_described(name):
    assert name in [cell.strip() for cell in FIRST_CELLS]


@pytest.mark.parametrize("mark", [transport.RETRANSMISSION, transport.DUPLICATE_MESSAGE, transport.DUPLICATE_ACK,
                                  transport.OLD_ACK, transport.GAP, transport.REFUSED, transport.SENT_AGAIN])
def test_every_mark_is_described(mark):
    assert any(cell.strip().startswith(f"`{mark}") for cell in FIRST_CELLS)
