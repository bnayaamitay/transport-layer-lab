# tests/test_broken_client.py
"""
Tests for broken_client.py. Every bug must really be there, otherwise a recording of it
would prove nothing about the checks of the dashboard.
"""
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from broken_client import BUGS
from congestion import Cubic
from server import Server
from settings import Settings

ROOT = Path(__file__).parent.parent


def make_sender(bug, window):
    """A sender with a bug: 80 bytes in segments of 20, and a congestion window of 2 at first."""
    return BUGS[bug](b"x" * 80, window, 1.0, Cubic(window), 20, 64)


def numbers(packets):
    """The segment numbers of some packets."""
    return [packet.seq for packet in packets]


def test_the_window_bug_sends_one_segment_too_many():
    sender = make_sender("window", window=2)
    assert numbers(sender.new_packets(0.0)) == [0, 1, 2]


def test_the_timeout_bug_never_sends_the_lost_segment_again():
    sender = make_sender("timeout", window=2)
    assert numbers(sender.new_packets(0.0)) == [0, 1]
    sender.on_ack(0, 0.1)                                    # M1 is lost, its ACK never comes
    assert numbers(sender.new_packets(0.1)) == [2]
    assert sender.on_timeout(1.1) == []
    assert numbers(sender.new_packets(1.1)) == [3]           # it moved on, without M1


@pytest.fixture
def port(tmp_path, monkeypatch):
    """The port of a running server that accepts messages of 20 bytes."""
    monkeypatch.setattr("server.LONGEST_WAIT", 0.02)         # so that stop() works quickly
    server = Server(("127.0.0.1", 0), Settings(maximum_msg_size=20, timeout=0.2),
                    tmp_path / "received", lambda event, **fields: None)
    thread = threading.Thread(target=server.serve)
    thread.start()
    yield server.address[1]
    server.stop()
    thread.join(3)


def run_program(tmp_path, *arguments):
    """Run broken_client.py with these arguments, as a user does, and wait until it ends."""
    return subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "broken_client.py"), *arguments],
                          cwd=tmp_path, capture_output=True, text=True, timeout=20)


@pytest.mark.parametrize("bug, exit_code, result", [
    ("window", 0, "identical copy at the server"),           # the bug cannot be seen in the result
    ("timeout", 1, "DIFFERENT content at the server")])
def test_the_program_is_the_real_client_with_one_bug(tmp_path, port, bug, exit_code, result):
    """M1 is lost in both runs. The client with the window bug still sends it again."""
    finished = run_program(tmp_path, bug, "--text", "x" * 80, "--window-size", "2", "--timeout", "0.2",
                           "--loss-prob", "0", "--delay-ms", "0", "--drop", "DATA 1", "--port", str(port))
    assert finished.returncode == exit_code
    assert result in finished.stdout


@pytest.mark.parametrize("arguments", [(), ("gravity",)])
def test_without_a_known_bug_it_explains_how_to_run(tmp_path, arguments):
    finished = run_program(tmp_path, *arguments)
    assert finished.returncode != 0
    assert "window|timeout" in finished.stderr and "Traceback" not in finished.stderr
