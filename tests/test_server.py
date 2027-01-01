# tests/test_server.py
"""
Tests for server.py. The server runs in a thread with a real UDP socket, and the test
plays the client: it sends every message by hand and looks at the answers.
"""
import hashlib
import socket
import threading
import time

import pytest

from messages import ACK, DATA, FIN, FIN_ACK, RST, SYN, SYN_ACK, decode, encode
from server import Server
from settings import Settings

CONN = 48213


class ManualClient:
    """Sends one message at a time and waits for one answer."""

    def __init__(self, server_address, conn=CONN):
        """
        Args:
            server_address: where to send.
            conn: the connection number.
        """
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(2)
        self.server = server_address
        self.conn = conn

    def send(self, msg_type, payload=b"", **fields):
        """Send one message without waiting for an answer."""
        self.sock.sendto(encode(msg_type, self.conn, payload, **fields), self.server)

    def receive(self):
        """Wait for one message from the server."""
        return decode(self.sock.recvfrom(65535)[0])

    def ask(self, msg_type, payload=b"", **fields):
        """Send one message and return the answer."""
        self.send(msg_type, payload, **fields)
        return self.receive()

    def connect(self):
        """The whole handshake. Returns the SYN/ACK."""
        answer = self.ask(SYN, attempt=1)
        self.send(ACK, ack=-1)
        return answer

    def data(self, seq, payload, attempt=1, **fields):
        """Send one DATA message and return the ACK."""
        return self.ask(DATA, payload, seq=seq, attempt=attempt, **fields)

    def finish(self, data, segments, sha256=None):
        """Send FIN for this data and return the FIN/ACK. `sha256` replaces the right value."""
        return self.ask(FIN, attempt=1, segments=segments, bytes=len(data),
                        sha256=sha256 or hashlib.sha256(data).hexdigest())

    def is_quiet(self, seconds=0.1):
        """True if the server sends nothing for this many seconds."""
        self.sock.settimeout(seconds)
        try:
            self.sock.recvfrom(65535)
            return False
        except TimeoutError:
            return True
        finally:
            self.sock.settimeout(2)


@pytest.fixture
def start(tmp_path, monkeypatch):
    """Returns a function that starts a server and gives (its address, its log)."""
    monkeypatch.setattr("server.LONGEST_WAIT", 0.02)           # so that stop() works quickly
    running = []

    def start_server(**settings):
        """Start a server in a thread. Returns (its address, its log)."""
        events = []
        server = Server(("127.0.0.1", 0), Settings(**settings), tmp_path / "received",
                        lambda event, **fields: events.append((event, fields)))
        thread = threading.Thread(target=server.serve)
        thread.start()
        running.append((server, thread))
        return server.address, events

    yield start_server
    for server, thread in running:
        server.stop()
        thread.join(3)
        assert not thread.is_alive()


# --------------------------------------------------------- a whole transfer --
def test_the_example_with_a_missing_segment(start, tmp_path):
    address, events = start(maximum_msg_size=20)
    client = ManualClient(address)
    syn_ack = client.connect()
    assert (syn_ack.type, syn_ack["max_msg_size"], syn_ack["rwnd"]) == (SYN_ACK, 20, 64)

    assert client.data(0, b"M0 ")["ack"] == 0
    assert client.data(2, b"M2 ")["ack"] == 0              # M1 is missing
    assert client.data(3, b"M3")["ack"] == 0
    assert client.data(1, b"M1 ", attempt=2)["ack"] == 3   # the gap is closed

    answer = client.finish(b"M0 M1 M2 M3", segments=4)
    assert (answer.type, answer["ok"], answer["bytes"]) == (FIN_ACK, True, 11)
    assert (tmp_path / "received" / f"message_{CONN}.txt").read_bytes() == b"M0 M1 M2 M3"

    statuses = [fields["status"] for event, fields in events
                if event == "RECEIVED" and fields["type"] == DATA]
    assert statuses == ["in order", "after a gap", "after a gap", "in order"]
    deadline = time.monotonic() + 1                        # the server logs the end after its answer
    while events[-1][0] != "END" and time.monotonic() < deadline:
        time.sleep(0.01)
    assert events[-1][0] == "END" and events[-1][1]["ok"] is True
    assert events[-2][1]["type"] == FIN_ACK


def test_an_empty_message(start, tmp_path):
    client = ManualClient(start()[0])
    client.connect()
    assert client.finish(b"", segments=0)["ok"] is True
    assert (tmp_path / "received" / f"message_{CONN}.txt").read_bytes() == b""


def test_wrong_content_is_reported_and_not_saved(start, tmp_path):
    client = ManualClient(start()[0])
    client.connect()
    client.data(0, b"what arrived")
    assert client.finish(b"what was sent", segments=1)["ok"] is False
    assert not (tmp_path / "received").exists()


def test_a_missing_segment_at_the_end_is_reported(start):
    client = ManualClient(start()[0])
    client.connect()
    client.data(0, b"ab")
    assert client.finish(b"ab", segments=2)["ok"] is False


# --------------------------------------------------------------- handshake ---
def test_a_repeated_syn_is_answered_again(start):
    client = ManualClient(start()[0])
    first, second = client.ask(SYN, attempt=1), client.ask(SYN, attempt=2)
    assert (first.type, first["attempt"]) == (SYN_ACK, 1)
    assert (second.type, second["attempt"]) == (SYN_ACK, 2)


def test_syn_ack_is_sent_again_until_the_ack_arrives(start):
    address, events = start(timeout=0.15)
    client = ManualClient(address)
    assert client.ask(SYN, attempt=1)["attempt"] == 1
    assert client.receive()["attempt"] == 2                # nobody asked: the server's own timer
    client.send(ACK, ack=-1)
    assert client.is_quiet(0.4)
    assert ("TIMEOUT", {"type": SYN_ACK, "conn": CONN, "timeout_s": 0.15}) in events


def test_data_also_completes_the_handshake(start):
    """The ACK of the handshake was lost, but DATA proves that the client got our SYN/ACK."""
    address, events = start(timeout=0.15)
    client = ManualClient(address)
    client.ask(SYN, attempt=1)
    assert client.data(0, b"x")["ack"] == 0
    assert client.is_quiet(0.4)
    assert [fields["by"] for event, fields in events if event == "CONNECTED"] == [DATA]


def test_a_client_that_disappears_during_the_handshake_is_forgotten(start, monkeypatch):
    monkeypatch.setattr("sender.MIN_PATIENCE", 0.0)
    address, _ = start(timeout=0.01)
    client = ManualClient(address)
    client.send(SYN, attempt=1)
    while not client.is_quiet(0.3):
        pass
    assert client.data(0, b"x").type == RST


# --------------------------------------------- duplicates and lost answers ---
def test_every_copy_is_acknowledged_at_once(start):
    client = ManualClient(start()[0])
    client.connect()
    assert [client.data(0, b"x", attempt)["ack"] for attempt in (1, 2, 3)] == [0, 0, 0]


def test_a_repeated_fin_gets_the_same_answer(start):
    client = ManualClient(start()[0])
    client.connect()
    client.data(0, b"x")
    assert client.finish(b"x", 1).fields == client.finish(b"x", 1).fields
    assert client.data(0, b"x", attempt=2)["ack"] == 0     # a late copy, after the end


def test_controlled_loss_of_the_answers(start):
    address, events = start(drop=((SYN_ACK, None), (ACK, 0), (FIN_ACK, None)))
    client = ManualClient(address)
    client.send(SYN, attempt=1)
    assert client.is_quiet()
    assert client.ask(SYN, attempt=2).type == SYN_ACK
    client.send(DATA, b"x", seq=0, attempt=1)
    assert client.is_quiet()
    assert client.data(0, b"x", attempt=2)["ack"] == 0
    fields = dict(attempt=1, segments=1, bytes=1, sha256=hashlib.sha256(b"x").hexdigest())
    client.send(FIN, **fields)
    assert client.is_quiet()
    assert client.ask(FIN, **fields)["ok"] is True
    assert [fields["type"] for event, fields in events if event == "DROPPED"] == [SYN_ACK, ACK, FIN_ACK]


# --------------------------------------------------- Dynamic Message Size ----
def test_the_size_is_in_every_ack_only_when_it_is_dynamic(start):
    fixed = ManualClient(start(maximum_msg_size=400)[0])
    fixed.connect()
    assert fixed.data(0, b"x").get("max_msg_size") is None

    address, events = start(maximum_msg_size=400, dynamic_message_size=True)
    dynamic = ManualClient(address)
    dynamic.connect()
    assert dynamic.data(0, b"x")["max_msg_size"] == 400
    assert dynamic.data(2, b"x")["max_msg_size"] == 200    # a gap: the server asks for less
    assert [(fields["old"], fields["new"]) for event, fields in events
            if event == "MAX_MSG_SIZE"] == [(400, 200)]


def test_a_message_above_the_maximum_is_refused_but_answered(start):
    address, events = start(maximum_msg_size=20)
    client = ManualClient(address)
    client.connect()
    assert client.data(0, b"x" * 21)["ack"] == -1
    assert client.data(0, b"x" * 20)["ack"] == 0
    assert [fields["status"] for event, fields in events
            if event == "RECEIVED" and fields["type"] == DATA] == ["too big", "in order"]


# ----------------------------------------------- strangers and bad messages --
def test_an_unknown_connection_gets_rst(start):
    client = ManualClient(start()[0])
    assert client.data(0, b"x").type == RST
    client.send(RST, reason="never answer RST with RST")
    assert client.is_quiet()


def test_bad_datagrams_do_not_stop_the_server(start):
    address, events = start()
    client = ManualClient(address)
    client.connect()
    for datagram in (b"", b"hello\n", b"\xff\xfe\n", b'{"type": "DATA", "conn": 1}\n', b"[]\n"):
        client.sock.sendto(datagram, address)
    assert client.data(0, b"still here")["ack"] == 0
    assert len([event for event, _ in events if event == "IGNORED"]) == 5


def test_two_clients_at_the_same_time(start, tmp_path):
    address, _ = start()
    first, second = ManualClient(address, conn=11111), ManualClient(address, conn=22222)
    first.connect()
    second.connect()
    assert first.data(0, b"first ")["ack"] == 0
    assert second.data(1, b"client")["ack"] == -1
    assert first.data(1, b"client")["ack"] == 1
    assert second.data(0, b"second ")["ack"] == 1
    assert first.finish(b"first client", 2)["ok"] and second.finish(b"second client", 2)["ok"]
    assert (tmp_path / "received" / "message_11111.txt").read_bytes() == b"first client"
    assert (tmp_path / "received" / "message_22222.txt").read_bytes() == b"second client"


def test_the_same_connection_number_from_two_computers_is_two_connections(start):
    address, _ = start()
    first, second = ManualClient(address), ManualClient(address)
    first.connect()
    second.connect()
    assert first.data(0, b"x")["ack"] == 0
    assert second.data(1, b"x")["ack"] == -1
