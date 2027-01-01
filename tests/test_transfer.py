# tests/test_transfer.py
"""
Whole transfers with sender.py and receiver.py, without sockets and without waiting.

Time is simulated: the test keeps a list of future events (a message arrives, the
timer runs out) and jumps from one to the next. This allows thousands of transfers,
over networks much worse than the real one: ACKs are lost too, and messages overtake
each other.
"""
import heapq
import itertools
import random

import pytest

from congestion import make_congestion_control
from receiver import RECEIVE_WINDOW, Receiver
from sender import Sender

RTT = 0.05


class Transfer:
    """One simulated transfer, with checks at every step."""

    def __init__(self, data, size, window, cc, dynamic=False, timeout=0.3, data_loss=0.0,
                 ack_loss=0.0, jitter=0.0, seed=1):
        """
        Args:
            data: the message.
            size: the message size that the server allows at first.
            window: window_size of the client.
            cc: "cubic" or "compound".
            dynamic: may the server change the message size?
            timeout: seconds until a retransmission.
            data_loss, ack_loss: the chance to lose a message in each direction, 0 to 1.
            jitter: the largest extra delay of a message, in seconds. Above 0, messages can
                    overtake each other.
            seed: the same seed gives the same network.
        """
        self.data = data
        self.window = window
        self.random = random.Random(seed)
        self.data_loss, self.ack_loss, self.jitter = data_loss, ack_loss, jitter
        self.now = 0.0
        self.events = []                          # heap of (time, tie breaker, direction, message)
        self.order = itertools.count()
        self.receiver = Receiver(size, dynamic)
        control = make_congestion_control(cc, min(window, RECEIVE_WINDOW))
        self.sender = Sender(data, window, timeout, control, size, RECEIVE_WINDOW)

    def travel(self, direction, message, loss):
        """
        Send a message to the other side, unless the network loses it.

        Args:
            direction: "data" or "ack".
            message: what arrives there.
            loss: the chance to lose it.
        """
        if self.random.random() >= loss:
            arrives = self.now + RTT / 2 + self.random.uniform(0, self.jitter)
            heapq.heappush(self.events, (arrives, next(self.order), direction, message))

    def transmit(self, packets):
        """Put what the sender decided to send on the network. No packet may be too large."""
        for packet in packets:
            assert len(packet.payload) <= self.sender.max_msg_size
            self.travel("data", packet, self.data_loss)

    def run(self):
        """
        Transfer everything.

            until all is acknowledged:
                send what the window allows
                jump to the next event: a message arrives, or the timer runs out
        """
        for _ in range(200_000):
            if self.sender.done:
                assert self.receiver.data == self.data
                assert self.receiver.ack == self.sender.next_seq - 1
                return self
            allowed = self.sender.window
            packets = self.sender.new_packets(self.now)
            if packets:
                in_flight = self.sender.next_seq - self.sender.base
                assert in_flight <= allowed <= min(self.window, RECEIVE_WINDOW)
            self.transmit(packets)
            assert self.sender.timer_ends is not None         # something is always being waited for
            if self.events and self.events[0][0] <= self.sender.timer_ends:
                self.now, _, direction, message = heapq.heappop(self.events)
                if direction == "data":
                    self.receiver.on_data(message.seq, message.payload, message.attempt,
                                          message.part, message.parts)
                    ack = (self.receiver.ack, self.receiver.max_msg_size)
                    self.travel("ack", ack, self.ack_loss)
                else:
                    self.transmit(self.sender.on_ack(message[0], self.now, message[1]))
            else:
                self.now = self.sender.timer_ends
                self.transmit(self.sender.on_timeout(self.now))
        raise AssertionError("the transfer does not end")


@pytest.mark.parametrize("cc", ["cubic", "compound"])
@pytest.mark.parametrize("window", [1, 2, 4, 64, 500])
@pytest.mark.parametrize("size", [1, 7, 400])
def test_perfect_network(cc, window, size):
    transfer = Transfer(random.Random(0).randbytes(3000), size, window, cc).run()
    assert transfer.sender.retransmissions == 0
    assert transfer.sender.next_seq == -(-3000 // size)


@pytest.mark.parametrize("cc", ["cubic", "compound"])
@pytest.mark.parametrize("dynamic", [False, True])
@pytest.mark.parametrize("seed", range(25))
def test_terrible_network(cc, dynamic, seed):
    """10% of the messages are lost in each direction, and the others arrive in any order."""
    chance = random.Random(seed)
    data = chance.randbytes(chance.randint(1, 4000))
    Transfer(data, size=chance.choice([1, 3, 20, 150, 400]), window=chance.choice([1, 3, 8, 64]),
             cc=cc, dynamic=dynamic, data_loss=0.1, ack_loss=0.1, jitter=0.1, seed=seed).run()


@pytest.mark.parametrize("cc", ["cubic", "compound"])
@pytest.mark.parametrize("timeout", [RTT / 2, RTT / 25])
def test_a_timeout_that_is_too_short_only_wastes_messages(cc, timeout):
    """The timer always runs out before the ACK can arrive. The data still gets there."""
    transfer = Transfer(b"x" * 2000, 100, 8, cc, timeout=timeout).run()
    assert transfer.sender.retransmissions > 0


def test_lost_acks_alone_do_not_need_retransmissions():
    """A later ACK also covers the segments of the lost ones."""
    transfer = Transfer(b"x" * 20_000, 100, 16, "cubic", ack_loss=0.3, seed=3).run()
    assert transfer.sender.retransmissions < 10
