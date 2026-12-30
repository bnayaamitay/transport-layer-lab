# receiver.py
"""
The receiving side of one connection: ACK numbers and reassembly.

There are no sockets here. server.py passes in every DATA message that arrives,
and sends the ACK that this class works out. This makes the logic easy to test.

    ack          the highest segment number received with nothing missing
                 before it (-1 when nothing arrived yet)
    M0, M2       M1 is missing: M2 is kept aside and ack stays 0
    then M1      the gap is closed: ack jumps to 2
"""
import math
from typing import Dict, Optional, Tuple

from settings import LARGEST_MSG_SIZE

# rwnd: how far ahead of the ACK the server accepts segments. It bounds the
# memory for segments that wait behind a gap, and the client never sends more.
RECEIVE_WINDOW = 64

# What on_data() did with a segment.
IN_ORDER = "in order"
AFTER_GAP = "after a gap"            # kept aside, an earlier segment is missing
DUPLICATE = "duplicate"              # we already have it
PART = "part"                        # one part of a segment whose other parts are missing
TOO_BIG = "too big"                  # refused: larger than the size we announced
NO_ROOM = "outside the window"       # refused: too far ahead of the ACK


class Receiver:
    """Collects the segments of one message and rebuilds it."""

    def __init__(self, max_msg_size: int, dynamic: bool = False):
        """
        Args:
            max_msg_size: the most bytes the server accepts in one DATA message.
            dynamic:      may that size change during the transfer?
        """
        self.ack = -1
        self.data = bytearray()                          # everything up to segment `ack`
        self._waiting: Dict[int, bytes] = {}             # segments that arrived after a gap
        # segments that come in parts: seq -> (how many parts, {part number: bytes})
        self._split: Dict[int, Tuple[int, Dict[int, bytes]]] = {}
        self._size = _MessageSize(max_msg_size, dynamic)

    @property
    def max_msg_size(self) -> int:
        """The size to announce in the next ACK."""
        return self._size.current

    def on_data(self, seq: int, payload: bytes, part: Optional[int] = None,
                parts: Optional[int] = None) -> str:
        """
        Take in one DATA message.

            refuse it if it is too big, a duplicate, or too far ahead
            if it is only a part: wait until the segment has all its parts
            keep the segment
            while the segment after `ack` is here: append it to the data, ack += 1

        Args:
            seq:         the segment number.
            payload:     its bytes.
            part, parts: "part 1 of 3", when the client had to split the segment.
        Returns:
            What happened: IN_ORDER, AFTER_GAP, DUPLICATE, PART, TOO_BIG or NO_ROOM.
            In every case the server answers with an ACK that carries self.ack.
        """
        if len(payload) > self._size.largest_announced:
            return TOO_BIG
        if seq <= self.ack or seq in self._waiting:
            return DUPLICATE
        if seq > self.ack + RECEIVE_WINDOW:
            return NO_ROOM
        if parts is not None:
            received = self._parts_of(seq, parts)
            if part in received:
                return DUPLICATE
            received[part] = payload
            if len(received) < parts:
                return PART
            payload = b"".join(received[number] for number in range(1, parts + 1))

        self._split.pop(seq, None)                       # complete, forget its parts
        self._waiting[seq] = payload
        if seq > self.ack + 1:
            if len(self._waiting) == 1:                  # the first one behind a new gap
                self._size.on_gap()
            return AFTER_GAP
        while self.ack + 1 in self._waiting:
            self.ack += 1
            self.data += self._waiting.pop(self.ack)
        self._size.on_in_order()
        return IN_ORDER

    def _parts_of(self, seq: int, parts: int) -> Dict[int, bytes]:
        """
        The parts of a split segment that are already here.

        If the message size changed between two retransmissions, the segment is
        now split differently, and the old parts do not fit the new ones. They
        are dropped; the client always sends all the parts again.

        Args:
            seq:   the segment number.
            parts: how many parts it has now.
        Returns:
            {part number: bytes}, empty for a new split.
        """
        if seq not in self._split or self._split[seq][0] != parts:
            self._split[seq] = (parts, {})
        return self._split[seq][1]


class _MessageSize:
    """
    The largest DATA message the server accepts right now.

    Without Dynamic Message Size it never changes. With it, the server reacts to
    what it sees:

        a gap (something was lost)     half the size, so the next loss costs less
        8 segments in order in a row   25% more, so fewer bytes go to headers

    The size stays between a quarter of the starting value and twice that value.
    """
    GROW_AFTER = 8
    GROWTH = 1.25

    def __init__(self, start: int, dynamic: bool):
        """
        Args:
            start:   the size the user chose.
            dynamic: False = never change it.
        """
        self.current = start
        # Segments cut before an update are still on their way when the size goes
        # down, so what we accept is limited by the largest size we ever announced.
        self.largest_announced = start
        self._dynamic = dynamic
        self._smallest = max(start // 4, 1)
        self._largest = min(start * 2, LARGEST_MSG_SIZE)
        self._in_a_row = 0

    def on_in_order(self) -> None:
        """A segment arrived with nothing missing before it."""
        self._in_a_row += 1
        if self._dynamic and self._in_a_row == self.GROW_AFTER:
            self._in_a_row = 0
            self._set(math.ceil(self.current * self.GROWTH))

    def on_gap(self) -> None:
        """A segment is missing."""
        self._in_a_row = 0
        if self._dynamic:
            self._set(self.current // 2)

    def _set(self, size: int) -> None:
        """Change the size, inside the legal range."""
        self.current = min(max(size, self._smallest), self._largest)
        self.largest_announced = max(self.largest_announced, self.current)
