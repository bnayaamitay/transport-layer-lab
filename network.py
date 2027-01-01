# network.py
"""
The way from the program to the UDP socket, with an emulated network on the way.

On loopback nothing is ever lost and a round trip takes microseconds, so a reliable
protocol would have nothing to recover from. EmulatedLink adds the missing trouble to
every DATA message, on the sending side, BEFORE sendto():

    sender --> lost? --> queue: wait delay_ms +- jitter --> sendto() --> loopback
                 |                                            |
                 v                                            v
              DROPPED in the log                    the frame in the capture

Why before sendto(): a message that the receiver throws away would still be in the
capture, and the log and the capture would tell two different stories. A message
dropped here never reaches the capture, so both describe the same reality.

All the other messages (handshake, ACK, closing) go through DirectLink, at once.
Both links can also lose messages on purpose: the "drop" setting names them.
"""
import queue
import random
import socket
import threading
import time
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from messages import DATA, encode
from sender import Packet
from settings import Drop

JITTER_MS = 10.0                # the delay is delay_ms plus a random -10 to +10 ms
LARGEST_DATAGRAM = 65535
CTRL_C_CHECK = 0.5              # seconds

# Room for a full window of large messages. The default of Windows is 64 KB, and what
# does not fit there is thrown away by the operating system without a word.
SOCKET_BUFFER = 4 * 1024 * 1024

Address = Tuple[str, int]
Log = Callable[..., None]


# ======================================================================
# The socket
# ======================================================================
def open_socket() -> socket.socket:
    """
    Create a UDP socket with large buffers.

    Returns:
        The socket. It is not bound to a port yet.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
    return sock


def receive(sock: socket.socket, timeout: float) -> Optional[Tuple[bytes, Address]]:
    """
    Wait for one datagram.

        until the timeout:
            wait for a short time (at most CTRL_C_CHECK), so Ctrl+C is noticed
            a datagram arrived: return it

    Args:
        sock:    a UDP socket.
        timeout: how long to wait, in seconds.
    Returns:
        (the bytes, the address of the sender), or None if nothing arrived in time.
    """
    deadline = time.monotonic() + timeout
    while True:
        left = max(deadline - time.monotonic(), 0.001)
        # Ctrl+C on Windows is noticed only between waits, so no wait is long.
        sock.settimeout(min(left, CTRL_C_CHECK))
        try:
            return sock.recvfrom(LARGEST_DATAGRAM)
        except TimeoutError:
            pass
        except ConnectionResetError:
            pass        # Windows: an earlier message found a closed port. Our timers handle that.
        if time.monotonic() >= deadline:
            return None


# ======================================================================
# Controlled loss
# ======================================================================
class ControlledLoss:
    """The messages that the user asked to lose. Every entry loses ONE message."""

    def __init__(self, drop: Sequence[Drop]):
        """
        Args:
            drop: (message type, number) pairs, e.g. (("SYN", None), ("DATA", 3)).
        """
        self._left: List[Drop] = list(drop)

    def takes(self, msg_type: str, number: Optional[int]) -> bool:
        """
        Should this message be lost? If so, its entry is used up.

        Args:
            msg_type: the message type.
            number:   the SEQ of a DATA message, the ACK number of a data ACK,
                      None for all the others.
        Returns:
            True if the message must not be sent.
        """
        if (msg_type, number) not in self._left:
            return False
        self._left.remove((msg_type, number))
        return True


# ======================================================================
# Everything except DATA
# ======================================================================
class DirectLink:
    """Sends a message at once. Only a controlled loss can stop it."""

    def __init__(self, sock: socket.socket, log: Log, drop: Sequence[Drop] = ()):
        """
        Args:
            sock: the UDP socket.
            log:  called as log(event, **fields).
            drop: the controlled losses.
        """
        self._sock = sock
        self._log = log
        self._controlled_loss = ControlledLoss(drop)

    def send(self, address: Address, msg_type: str, conn: int, handshake: bool = False,
             **fields: Any) -> None:
        """
        Send one message and write it in the log.

        Args:
            address:   where to.
            msg_type:  any type except DATA.
            conn:      the connection number.
            handshake: True for the ACK that ends the handshake. The setting
                       "drop: ACK" means this one, "drop: ACK 5" an ACK of data.
            fields:    the other header fields.
        """
        number = None if handshake else fields.get("ack")
        if self._controlled_loss.takes(msg_type, number):
            self._log("DROPPED", type=msg_type, conn=conn, cause="controlled loss", **fields)
            return
        self._log("SEND", type=msg_type, conn=conn, **fields)
        try:
            self._sock.sendto(encode(msg_type, conn, **fields), address)
        except ConnectionResetError:
            pass                                    # see receive()


# ======================================================================
# DATA
# ======================================================================
class _Waiting(NamedTuple):
    """A DATA message inside the emulated network."""
    entered: float              # when the sender sent it
    leaves: float               # when it goes to the socket
    packet: Packet


class EmulatedLink:
    """
    Sends DATA messages through an emulated network with loss and delay.

    The messages leave in the order they entered: like cars on a road with one
    lane, nobody overtakes a slow one. A burst of messages therefore piles up
    behind the slowest of them, and the round trip time rises above its minimum.
    This is what the delay-based part of Compound TCP reacts to.
    """

    def __init__(self, sock: socket.socket, address: Address, conn: int, loss_prob: float,
                 delay_ms: float, seed: int, drop: Sequence[Drop], log: Log):
        """
        Args:
            sock, address: where the messages go.
            conn:          the connection number.
            loss_prob:     the chance to lose a message, 0 to 1.
            delay_ms:      the average delay. 0 = no delay and no jitter.
            seed:          the same seed gives the same losses and jitter: the n-th
                           transmission has the same fate in every run.
            drop:          the controlled losses.
            log:           called as log(event, **fields).
        """
        self._sock = sock
        self._address = address
        self._conn = conn
        self._loss_prob = loss_prob
        self._delay_ms = delay_ms
        self._random = random.Random(seed)
        self._controlled_loss = ControlledLoss(drop)
        self._log = log
        self.dropped = 0                            # a counter for the summary
        self._last_leaves = 0.0
        self._queue: "queue.Queue[Optional[_Waiting]]" = queue.Queue()
        self._thread = threading.Thread(target=self._deliver, daemon=True)
        self._thread.start()

    def send(self, packet: Packet) -> None:
        """
        Put one DATA message into the emulated network. Returns immediately.

            draw a number in [0, 1) and a jitter
            controlled loss, or number < loss_prob:  DROPPED, never sent
            otherwise:  leaves at now + delay + jitter, but not before the
                        message in front of it

        Both random numbers are drawn every time, even when one is not needed.
        Otherwise a controlled loss would change the fate of all later messages.

        Args:
            packet: what the sender decided to transmit.
        """
        number = self._random.random()
        jitter_ms = self._random.uniform(-JITTER_MS, JITTER_MS)
        if self._controlled_loss.takes(DATA, packet.seq):
            self.dropped += 1
            self._record("DROPPED", packet, cause="controlled loss")
            return
        if number < self._loss_prob:
            self.dropped += 1
            self._record("DROPPED", packet, cause="random loss", number=round(number, 5))
            return
        delay_ms = max(self._delay_ms + jitter_ms, 0.0) if self._delay_ms > 0 else 0.0
        now = time.monotonic()
        self._last_leaves = max(self._last_leaves, now + delay_ms / 1000)
        self._queue.put(_Waiting(now, self._last_leaves, packet))

    def _deliver(self) -> None:
        """The thread: take the next message, wait until it leaves, send it."""
        while True:
            waiting = self._queue.get()
            if waiting is None:                     # close() was called
                return
            time.sleep(max(waiting.leaves - time.monotonic(), 0.0))
            packet = waiting.packet
            waited_ms = round((time.monotonic() - waiting.entered) * 1000, 3)
            self._record("WIRE", packet, waited_ms=waited_ms)
            try:
                self._sock.sendto(encode(DATA, self._conn, packet.payload, **_header(packet)),
                                  self._address)
            except ConnectionResetError:
                pass                                # see receive()

    def _record(self, event: str, packet: Packet, **more: Any) -> None:
        """
        Write what happened to a DATA message in the log.

        Args:
            event:  DROPPED or WIRE.
            packet: the message.
            more:   what else is known, e.g. the cause of the loss.
        """
        self._log(event, type=DATA, conn=self._conn, **_header(packet), **more)

    def close(self) -> None:
        """Deliver what is still on its way, and stop the thread."""
        self._queue.put(None)
        self._thread.join()


def _header(packet: Packet) -> Dict[str, int]:
    """
    The header fields that tell one DATA message from another.

    Args:
        packet: the message.
    Returns:
        seq and attempt, and also part and parts if the segment was split.
    """
    header = {"seq": packet.seq, "attempt": packet.attempt}
    if packet.part is not None:
        header.update(part=packet.part, parts=packet.parts)
    return header
