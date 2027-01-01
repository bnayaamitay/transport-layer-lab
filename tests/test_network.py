# tests/test_network.py
"""Tests for network.py: the emulated loss and delay, over real UDP sockets on loopback."""
import socket
import time

import pytest

import messages
from messages import ACK, DATA, SYN
from network import JITTER_MS, DirectLink, EmulatedLink
from sender import Packet

CONN = 7


class Recorder(list):
    """A log that keeps the events in a list."""

    def __call__(self, event, **fields):
        """Keep one event."""
        self.append((event, fields))

    def seqs(self, event):
        """The segment numbers of all the events with this name."""
        return [fields["seq"] for name, fields in self if name == event]


@pytest.fixture
def sockets():
    """A sending socket, a listening socket and the address of the listening one."""
    sending = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listening = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listening.bind(("127.0.0.1", 0))
    listening.settimeout(2)
    yield sending, listening, listening.getsockname()
    sending.close()
    listening.close()


def make_link(sockets, log, **settings):
    """An emulated link between the two sockets. Without loss and delay, unless the test asks for them."""
    values = {"loss_prob": 0.0, "delay_ms": 0.0, "seed": 1, "drop": (), **settings}
    return EmulatedLink(sockets[0], sockets[2], CONN, log=log, **values)


def receive(listening, count):
    """Wait for `count` messages and decode them."""
    return [messages.decode(listening.recvfrom(65535)[0]) for _ in range(count)]


# ------------------------------------------------------- DATA, no trouble ----
def test_data_arrives_in_order_and_unchanged(sockets):
    log = Recorder()
    link = make_link(sockets, log)
    link.send(Packet(0, 1, b"first\n\xff"))
    link.send(Packet(1, 2, b"second", part=1, parts=3))
    first, second = receive(sockets[1], 2)
    link.close()
    assert (first.type, first.conn, first["seq"], first["attempt"]) == (DATA, CONN, 0, 1)
    assert first.payload == b"first\n\xff" and first.get("part") is None
    assert (second["attempt"], second["part"], second["parts"]) == (2, 1, 3)
    assert log.seqs("WIRE") == [0, 1] and log.seqs("DROPPED") == []


# --------------------------------------------------------------- random loss -
def fates(sockets, count=200, **settings):
    """Send `count` messages and return the numbers of those that were dropped."""
    log = Recorder()
    link = make_link(sockets, log, **settings)
    for seq in range(count):
        link.send(Packet(seq, 1, b"x"))
    link.close()
    dropped, sent = log.seqs("DROPPED"), log.seqs("WIRE")
    assert sorted(dropped + sent) == list(range(count))      # each message has exactly one fate
    return dropped


def test_a_dropped_message_is_logged_and_never_sent(sockets):
    dropped = fates(sockets, count=50, loss_prob=0.1)
    arrived = [message["seq"] for message in receive(sockets[1], 50 - len(dropped))]
    assert dropped and arrived == [seq for seq in range(50) if seq not in dropped]
    sockets[1].settimeout(0.05)
    with pytest.raises(socket.timeout):
        sockets[1].recvfrom(65535)


def test_the_same_seed_gives_the_same_losses(sockets):
    assert fates(sockets, loss_prob=0.1, seed=5) == fates(sockets, loss_prob=0.1, seed=5)
    assert fates(sockets, loss_prob=0.1, seed=5) != fates(sockets, loss_prob=0.1, seed=6)


def test_the_losses_do_not_depend_on_the_delay(sockets):
    """CUBIC and Compound can only be compared if nothing else changes the random numbers."""
    without_delay = fates(sockets, count=60, loss_prob=0.1, delay_ms=0.0)
    assert without_delay == fates(sockets, count=60, loss_prob=0.1, delay_ms=1.0)


def test_the_number_of_losses_fits_the_probability(sockets):
    assert fates(sockets, loss_prob=0.0) == []
    assert 60 <= len(fates(sockets, count=4000, loss_prob=0.02)) <= 100        # expected: 80


# ------------------------------------------------------------ controlled loss
def test_controlled_loss_drops_one_transmission(sockets):
    log = Recorder()
    link = make_link(sockets, log, drop=((DATA, 1), (SYN, None)))
    for packet in (Packet(0, 1, b"a"), Packet(1, 1, b"b"), Packet(2, 1, b"c"), Packet(1, 2, b"b")):
        link.send(packet)
    arrived = [(message["seq"], message["attempt"]) for message in receive(sockets[1], 3)]
    link.close()
    assert arrived == [(0, 1), (2, 1), (1, 2)]
    assert [(event, fields["seq"], fields["attempt"], fields["cause"]) for event, fields in log
            if event == "DROPPED"] == [("DROPPED", 1, 1, "controlled loss")]


def test_naming_a_message_twice_drops_it_twice(sockets):
    log = Recorder()
    link = make_link(sockets, log, drop=((DATA, 0), (DATA, 0)))
    for attempt in (1, 2, 3):
        link.send(Packet(0, attempt, b"a"))
    assert receive(sockets[1], 1)[0]["attempt"] == 3
    link.close()


def test_controlled_loss_does_not_move_the_random_ones(sockets):
    random_only = fates(sockets, loss_prob=0.1, seed=5)
    survivor = next(seq for seq in range(200) if seq not in random_only)
    both = fates(sockets, loss_prob=0.1, seed=5, drop=((DATA, survivor),))
    assert sorted([*random_only, survivor]) == both


# ----------------------------------------------------------------- the delay -
def test_every_message_waits_for_its_delay(sockets):
    log = Recorder()
    link = make_link(sockets, log, delay_ms=60.0)
    started = time.monotonic()
    link.send(Packet(0, 1, b"x"))
    receive(sockets[1], 1)
    waited_ms = (time.monotonic() - started) * 1000
    link.close()
    assert 60 - JITTER_MS - 1 <= waited_ms <= 60 + JITTER_MS + 25          # + a slow computer
    assert log[0][1]["waited_ms"] == pytest.approx(waited_ms, abs=10)


def test_messages_leave_in_order_and_pile_up_behind_a_slow_one(sockets):
    log = Recorder()
    link = make_link(sockets, log, delay_ms=20.0)
    for seq in range(40):
        link.send(Packet(seq, 1, b"x"))
    assert [message["seq"] for message in receive(sockets[1], 40)] == list(range(40))
    link.close()
    waited = [fields["waited_ms"] for _, fields in log]
    # nobody overtakes, so the last ones waited as long as the slowest one before them
    assert sum(waited[-10:]) / 10 > 20 + JITTER_MS / 2


def test_close_waits_for_messages_that_are_still_on_their_way(sockets):
    link = make_link(sockets, Recorder(), delay_ms=50.0)
    link.send(Packet(0, 1, b"x"))
    link.close()
    assert receive(sockets[1], 1)[0]["seq"] == 0


# ------------------------------------------------------- all other messages --
def test_other_messages_are_sent_at_once(sockets):
    log = Recorder()
    link = DirectLink(sockets[0], log)
    link.send(sockets[2], SYN, CONN, attempt=1)
    link.send(sockets[2], ACK, CONN, ack=5, max_msg_size=200)
    syn, ack = receive(sockets[1], 2)
    assert (syn.type, syn.conn) == (SYN, CONN)
    assert (ack.type, ack["ack"], ack["max_msg_size"]) == (ACK, 5, 200)
    assert log == [("SEND", {"type": SYN, "conn": CONN, "attempt": 1}),
                   ("SEND", {"type": ACK, "conn": CONN, "ack": 5, "max_msg_size": 200})]


def test_controlled_loss_of_other_messages(sockets):
    log = Recorder()
    link = DirectLink(sockets[0], log, drop=((SYN, None), (ACK, 5), (DATA, 3)))
    link.send(sockets[2], SYN, CONN, attempt=1)
    link.send(sockets[2], SYN, CONN, attempt=2)
    link.send(sockets[2], ACK, CONN, ack=4)
    link.send(sockets[2], ACK, CONN, ack=5)
    link.send(sockets[2], ACK, CONN, ack=5)
    arrived = [(message.type, message.get("attempt") or message.get("ack"))
               for message in receive(sockets[1], 3)]
    assert arrived == [(SYN, 2), (ACK, 4), (ACK, 5)]
    assert [event for event, _ in log] == ["DROPPED", "SEND", "SEND", "DROPPED", "SEND"]


def test_the_ack_of_the_handshake_is_not_a_data_ack(sockets):
    """"drop: ACK" means the third handshake message, also when the server reads the same file."""
    client = DirectLink(sockets[0], Recorder(), drop=((ACK, None),))
    server = DirectLink(sockets[0], Recorder(), drop=((ACK, None),))
    client.send(sockets[2], ACK, CONN, ack=-1, handshake=True)
    client.send(sockets[2], ACK, CONN, ack=-1, handshake=True)
    server.send(sockets[2], ACK, CONN, ack=-1)
    assert len(receive(sockets[1], 2)) == 2
    sockets[1].settimeout(0.05)
    with pytest.raises(socket.timeout):
        sockets[1].recvfrom(65535)
