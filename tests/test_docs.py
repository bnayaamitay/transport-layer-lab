# tests/test_docs.py
"""The documents describe the program as it is now, and their examples are real."""
import json
import re
from pathlib import Path

import pytest

from messages import DATA, REQUIRED_FIELDS, SMALLEST_VALUE, TEXT_FIELDS, decode
from settings import OPTIONS, Settings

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


# ---------------------------------------------------------------------------
# README.md
# ---------------------------------------------------------------------------
README = (ROOT / "README.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("name", OPTIONS)
def test_the_readme_describes_every_setting(name):
    option = f"`--{name.replace('_', '-')}`"
    row = next(line.split("|") for line in README.splitlines() if line.startswith("|") and option in line)
    in_file, default = row[1].strip(" `"), row[3].strip()
    assert "_".join(in_file.split()) == name
    value = getattr(Settings, name)
    assert default == ("none" if value in ("", None, ()) else f"{value:g}" if isinstance(value, float) else str(value))


@pytest.mark.parametrize("name", [path.stem for path in sorted((ROOT / "scenarios").glob("[0-9]*.txt"))])
def test_the_readme_describes_every_scenario(name):
    assert any(f"`{name}`" in cell for cell in first_cells(README))


def test_the_example_in_the_readme_is_the_example_input_file():
    assert (ROOT / "input_config.txt").read_text(encoding="utf-8").strip() in README


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------
def anchors(text):
    """The anchors that GitHub makes from the headings: "### 7.5 What a real" -> "75-what-a-real"."""
    headings = re.findall(r"^#+ (.+)$", text, re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in headings}


@pytest.mark.parametrize("name", ["README.md", "protocol.md", "dashboard/README.md"])
def test_the_links_between_the_documents_work(name):
    document = ROOT / name
    for target in re.findall(r"\]\((?!https?:)([^)]+)\)", document.read_text(encoding="utf-8")):
        file, _, anchor = target.partition("#")
        linked = document.parent / file
        assert linked.exists(), target
        assert not anchor or anchor in anchors(linked.read_text(encoding="utf-8")), target
