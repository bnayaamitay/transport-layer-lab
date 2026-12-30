# tests/test_docs.py
"""The documents describe the program as it is now, and their examples are real."""
import json
import re
from pathlib import Path

import pytest

from messages import DATA, REQUIRED_FIELDS, SMALLEST_VALUE, TEXT_FIELDS, decode

ROOT = Path(__file__).resolve().parent.parent
PROTOCOL = (ROOT / "protocol.md").read_text(encoding="utf-8")


def first_cells(text):
    """The first cell of every table row."""
    return [line.split("|")[1] for line in text.splitlines() if line.startswith("|")]


@pytest.mark.parametrize("name", ["type", *REQUIRED_FIELDS, *SMALLEST_VALUE, *TEXT_FIELDS, "ok"])
def test_the_protocol_describes_every_message_type_and_field(name):
    assert any(f"`{name}`" in cell for cell in first_cells(PROTOCOL))


def test_the_examples_in_the_protocol_are_legal_messages():
    headers = re.findall(r'\{"type": .*?\}', PROTOCOL)
    assert len(headers) >= 15
    for header in headers:
        fields = json.loads(header)
        payload = b"x" * fields["len"] if fields["type"] == DATA else b""
        assert decode(header.encode("utf-8") + b"\n" + payload).type == fields["type"]


def test_the_sections_that_the_protocol_mentions_exist():
    headings = re.findall(r"^#+ (\d+(?:\.\d+)?)", PROTOCOL, re.MULTILINE)
    mentioned = re.findall(r"sections? (\d+(?:\.\d+)?)(?: and (\d+(?:\.\d+)?))?", PROTOCOL)
    assert mentioned
    for numbers in mentioned:
        assert all(number in headings for number in numbers if number)
