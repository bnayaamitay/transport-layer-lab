# tests/test_record.py
"""Tests for record.py: which client runs in which scenario. The recording itself needs Wireshark."""
import pytest

import record
from broken_client import BUGS
from settings import read_input_file


@pytest.mark.parametrize("name, program", [
    ("1_no_loss", ["client.py"]),
    ("8_broken_window", ["broken_client.py", "window"]),
    ("9_broken_timeout", ["broken_client.py", "timeout"])])
def test_the_client_of_a_scenario(name, program):
    assert record.client_program(name) == program


@pytest.mark.parametrize("name", record.BROKEN)
def test_a_broken_scenario_has_an_input_file_and_a_known_bug(name):
    assert read_input_file(record.SCENARIOS / f"{name}.txt")
    assert record.BROKEN[name] in BUGS


@pytest.mark.parametrize("different, exit_code", [
    ([], 0),
    (["9_broken_timeout"], 0),                               # a client with a bug may fail
    (["1_no_loss"], 1)])
def test_only_the_real_client_must_deliver_the_message(monkeypatch, different, exit_code):
    """`different` = the scenarios after which the server does not have the same bytes."""
    monkeypatch.setattr("record.record", lambda name, dumpcap: name not in different)
    monkeypatch.setattr("record.find_dumpcap", lambda: "dumpcap")
    monkeypatch.setattr("sys.argv", ["record.py"])
    with pytest.raises(SystemExit) as stopped:
        record.main()
    assert stopped.value.code == exit_code
