# tests/test_client.py
"""
Tests for client.py: complete transfers between the real client and the real server,
over UDP sockets on loopback, and the ways a transfer can fail.
"""
import hashlib
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from client import Client, ConnectionFailed
from messages import ACK, DATA, FIN, FIN_ACK, RST, SYN, SYN_ACK, decode, encode
from server import Server
from settings import Settings

ROOT = Path(__file__).parent.parent
TEXT = ("שלום, this is a message with several lines.\r\n" * 40).encode("utf-8")


class Events(list):
    """A log in memory."""

    def __call__(self, event, **fields):
        """Keep one event, like EventLog but without a file."""
        self.append((event, fields))

    def of(self, event, **wanted):
        """The fields of all the events with this name, and with these values."""
        return [fields for name, fields in self
                if name == event and all(fields.get(key) == value for key, value in wanted.items())]


@pytest.fixture
def start_server(tmp_path, monkeypatch):
    """Returns a function that starts a server and gives (its address, its log)."""
    monkeypatch.setattr("server.LONGEST_WAIT", 0.02)           # so that stop() works quickly
    running = []

    def start(settings):
        """Start a server in a thread. Returns (its address, its log)."""
        events = Events()
        server = Server(("127.0.0.1", 0), settings, tmp_path / "received", events)
        thread = threading.Thread(target=server.serve)
        thread.start()
        running.append((server, thread))
        return server.address, events

    yield start
    for server, thread in running:
        server.stop()
        thread.join(3)


def quick(**changes):
    """Settings for a fast test."""
    values = dict(maximum_msg_size=100, window_size=8, timeout=0.2, loss_prob=0.0, delay_ms=0.0)
    return Settings(**{**values, **changes})


def run(start_server, tmp_path, data, settings):
    """
    One whole transfer. Checks that the saved file is identical to the source.

    Args:
        start_server, tmp_path: the fixtures of the test.
        data: the message.
        settings: used by both sides.
    Returns:
        (the summary of the client, the log of the client, the log of the server).
    """
    address, server_events = start_server(settings)
    events = Events()
    client = Client(address, settings, events)
    summary = client.run(data)
    assert summary["ok"]
    assert (tmp_path / "received" / f"message_{client.conn}.txt").read_bytes() == data
    return summary, events, server_events


# ------------------------------------------------------------- transfers -----
@pytest.mark.parametrize("cc", ["cubic", "compound"])
@pytest.mark.parametrize("size, window", [(400, 4), (20, 2), (1, 64), (60_000, 1)])
def test_no_loss(start_server, tmp_path, cc, size, window):
    settings = quick(maximum_msg_size=size, window_size=window, cc=cc)
    summary, events, _ = run(start_server, tmp_path, TEXT, settings)
    assert summary["segments"] == -(-len(TEXT) // size)
    assert (summary["retransmissions"], summary["timeouts"], summary["dropped"]) == (0, 0, 0)
    assert summary["bytes"] == len(TEXT)
    assert max(fields["in_flight"] for fields in events.of("SEND", type=DATA)) <= window


@pytest.mark.parametrize("cc", ["cubic", "compound"])
@pytest.mark.parametrize("dynamic", [False, True])
def test_loss_and_delay(start_server, tmp_path, cc, dynamic):
    settings = quick(cc=cc, dynamic_message_size=dynamic, loss_prob=0.1, delay_ms=5, seed=3,
                     maximum_msg_size=30)
    summary, events, _ = run(start_server, tmp_path, TEXT, settings)
    assert summary["dropped"] > 0
    # every message that was lost was sent again
    assert summary["retransmissions"] >= summary["dropped"]
    for lost in events.of("DROPPED"):
        assert events.of("SEND", type=DATA, seq=lost["seq"], attempt=lost["attempt"] + 1)


@pytest.mark.parametrize("data", [b"", b"x", b"\x00\xff\n" * 500])
def test_unusual_messages(start_server, tmp_path, data):
    summary, _, _ = run(start_server, tmp_path, data, quick())
    assert summary["bytes"] == len(data)


def test_controlled_loss_is_recovered_by_a_timeout(start_server, tmp_path):
    settings = quick(maximum_msg_size=20, window_size=2, drop=((DATA, 1),))
    summary, events, _ = run(start_server, tmp_path, b"x" * 80, settings)
    assert (summary["segments"], summary["retransmissions"], summary["timeouts"]) == (4, 1, 1)
    timeout = events.of("TIMEOUT")[0]
    assert timeout["seq"] == 1 and timeout["timeout_s"] == 0.2
    assert [fields["reason"] for fields in events.of("SEND", seq=1)] == ["new", "timeout"]


def test_controlled_loss_in_a_large_window_is_recovered_without_a_timeout(start_server, tmp_path):
    settings = quick(maximum_msg_size=20, drop=((DATA, 6),), timeout=2.0)
    summary, events, _ = run(start_server, tmp_path, b"x" * 400, settings)
    assert (summary["retransmissions"], summary["timeouts"]) == (1, 0)
    assert events.of("LOSS")[0]["seq"] == 6


# ------------------------------------------------- lost control messages ----
@pytest.mark.parametrize("drop", [
    ((SYN, None),), ((SYN_ACK, None),), ((ACK, None),), ((FIN, None),), ((FIN_ACK, None),),
    ((SYN, None), (SYN, None), (SYN_ACK, None), (ACK, None), (FIN, None), (FIN_ACK, None)),
    ((ACK, 0), (ACK, 1), (ACK, 2), (ACK, 3)),
])
@pytest.mark.parametrize("data", [b"", b"x" * 400])
def test_any_message_of_the_handshake_and_the_closing_can_be_lost(start_server, tmp_path, drop, data):
    run(start_server, tmp_path, data, quick(drop=drop, timeout=0.1))


def test_a_lost_handshake_ack_is_sent_again(start_server, tmp_path):
    """The first DATA waits 60 ms in the emulated network, so the server's timer runs out first."""
    settings = quick(drop=((ACK, None),), timeout=0.03, delay_ms=60)
    _, events, server_events = run(start_server, tmp_path, b"x", settings)
    assert len(server_events.of("SEND", type=SYN_ACK)) >= 2
    assert events.of("SEND", type=ACK, ack=-1)


# ------------------------------------------------------------- failures ------
def test_no_server(monkeypatch):
    monkeypatch.setattr("sender.MIN_PATIENCE", 0.0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        nobody = sock.getsockname()                 # free again after the with block
    with pytest.raises(ConnectionFailed, match="does not answer"):
        Client(nobody, quick(timeout=0.02), Events()).run(b"x")


class FakeServer:
    """A server that answers whatever the test tells it to."""

    def __init__(self, answer):
        """
        Args:
            answer: gets a Message and returns the datagrams to send back.
        """
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(3)
        self.address = self.sock.getsockname()
        self.answer = answer
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        """The thread: answer every message until the socket is closed."""
        try:
            while True:
                datagram, address = self.sock.recvfrom(65535)
                for reply in self.answer(decode(datagram)):
                    self.sock.sendto(reply, address)
        except OSError:
            pass


def polite(message):
    """Answers like a server that receives one segment."""
    conn = message.conn
    if message.type == SYN:
        return [encode(SYN_ACK, conn, max_msg_size=100, rwnd=64)]
    if message.type == DATA:
        return [encode(ACK, conn, ack=message["seq"])]
    if message.type == FIN:
        return [encode(FIN_ACK, conn, ok=True, bytes=message["bytes"], sha256=message["sha256"])]
    return []


def test_a_server_that_was_restarted_in_the_middle():
    def answer(message):
        """Does not know the connection any more when DATA arrives."""
        if message.type == DATA:
            return [encode(RST, message.conn, reason="unknown connection")]
        return polite(message)
    with pytest.raises(ConnectionFailed, match="unknown connection"):
        Client(FakeServer(answer).address, quick(), Events()).run(b"x")


@pytest.mark.parametrize("ok, sha256", [
    (False, hashlib.sha256(b"y").hexdigest()),
    (True, hashlib.sha256(b"y").hexdigest()),           # the client checks for itself
])
def test_different_content_at_the_server_is_a_failure(ok, sha256):
    def answer(message):
        """Polite until the end, and then reports other content."""
        if message.type == FIN:
            return [encode(FIN_ACK, message.conn, ok=ok, bytes=1, sha256=sha256)]
        return polite(message)
    events = Events()
    assert Client(FakeServer(answer).address, quick(), events).run(b"x")["ok"] is False
    assert events.of("END")[0]["ok"] is False


def test_messages_that_do_not_belong_to_the_connection_are_ignored():
    def answer(message):
        """Sends four strange datagrams before every right answer."""
        strange = [b"garbage", b"", encode(ACK, message.conn + 1, ack=0),
                   encode(FIN_ACK, message.conn, ok=True, bytes=0, sha256="") if message.type == DATA
                   else b"\n"]
        return strange + polite(message)
    events = Events()
    assert Client(FakeServer(answer).address, quick(), events).run(b"x" * 300)["ok"]
    assert len(events.of("IGNORED")) >= 9


# ----------------------------------------------------- the real programs -----
def test_the_two_programs_with_one_input_file(tmp_path):
    """Exactly what a user does: python server.py --config ..., python client.py --config ..."""
    message = "first line\nשורה שנייה\n" * 30
    (tmp_path / "input.txt").write_text(message, encoding="utf-8", newline="\n")
    (tmp_path / "input_config.txt").write_text(
        'message:"./input.txt"\nmaximum_msg_size:50\nwindow_size:4\ntimeout:0.3\n'
        'dynamic message size:True\ncc:compound\nloss_prob:0.1\ndelay_ms:5\nseed:4\n', encoding="utf-8")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])

    def start(program):
        # The output goes to a file. A pipe that nobody reads fills up after some lines,
        # and then print() blocks and the program hangs.
        """Start one of the programs in the folder of the test."""
        output = open(tmp_path / f"{program}.out", "wb")
        return subprocess.Popen(
            [sys.executable, "-X", "utf8", str(ROOT / program), "--config", "input_config.txt",
             "--port", port, "--log", f"{program}.jsonl"], cwd=tmp_path, stdout=output, stderr=output)

    def printed(program):
        """What this program printed until now."""
        return (tmp_path / f"{program}.out").read_text(encoding="utf-8")

    server = start("server.py")
    try:
        deadline = time.monotonic() + 10
        while "START" not in printed("server.py"):
            assert time.monotonic() < deadline and server.poll() is None
            time.sleep(0.02)
        client = start("client.py")
        client.wait(timeout=30)
    finally:
        server.kill()
        server.wait()
    output = printed("client.py")
    assert client.returncode == 0, output
    assert "identical" in output
    saved = list((tmp_path / "received").iterdir())
    assert len(saved) == 1 and saved[0].read_bytes() == message.encode("utf-8")
    assert (tmp_path / "client.py.jsonl").exists() and (tmp_path / "server.py.jsonl").exists()


def test_a_bad_setting_stops_the_client_with_an_explanation(tmp_path):
    result = subprocess.run([sys.executable, str(ROOT / "client.py"), "--text", "x", "--cc", "reno"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=20)
    assert result.returncode != 0
    assert "cubic or compound" in result.stderr and "Traceback" not in result.stderr
