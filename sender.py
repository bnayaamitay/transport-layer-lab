# sender.py
"""
The sending side of one transfer: segments, sliding window, timer, retransmissions.

There are no sockets here. client.py tells this class what happened (an ACK
arrived, the timer ran out) and puts the packets it returns on the network.

    acknowledged | sent, waiting for an ACK | allowed to be sent | not yet
    ...  M3  M4  |  M5    M6    M7    M8    |      M9   M10      | M11 ...
                    ^ base                     ^ next_seq
                    |<---------------- window ------------------>|

How a lost segment is found:
    * the timer runs out. There is ONE timer, for the oldest segment without an
      ACK (base).
    * three duplicate ACKs. The server repeats the same ACK for every segment
      that arrives after a gap, so three of them mean that base is missing while
      later segments do arrive. This is much faster than waiting for the timer.
"""
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, NamedTuple, Optional

from congestion import CongestionControl
from messages import ACK, DATA

DUPLICATE_ACKS_FOR_LOSS = 3

# The other side is considered gone after this many copies of one message without an
# answer, but not before this many seconds. (A user can choose a timeout that is much
# shorter than the round trip, and then 10 copies leave before one ACK can arrive.)
MAX_ATTEMPTS = 10
MIN_PATIENCE = 3.0


def is_hopeless(attempts: int, waited: float) -> bool:
    """
    Is it time to give up on a message?

    Args:
        attempts: how many times it was sent.
        waited:   seconds since it was sent for the first time.
    Returns:
        True if the other side is probably gone.
    """
    return attempts >= MAX_ATTEMPTS and waited >= MIN_PATIENCE


class GaveUp(Exception):
    """A message was sent again and again, and never answered."""


class Packet(NamedTuple):
    """One DATA message to put on the network."""
    seq: int
    attempt: int                    # 1 = first transmission, 2 = first retransmission, ...
    payload: bytes
    part: Optional[int] = None      # only when the segment had to be split (see _transmit)
    parts: Optional[int] = None


@dataclass
class _Segment:
    """A segment that was sent and has no ACK yet."""
    payload: bytes
    first_sent_at: float
    sent_at: float                  # time of the last transmission
    attempts: int = 0


def _ignore(event: str, **fields: Any) -> None:
    """
    Default for `log`: do nothing, because nobody wants the log.

    Args:
        event:  the name of the event.
        fields: what is known about it.
    """


class Sender:
    """Decides which segment to send, and when."""

    def __init__(self, data: bytes, window_size: int, timeout: float, control: CongestionControl,
                 max_msg_size: int, rwnd: int, log: Callable[..., None] = _ignore):
        """
        Args:
            data:         all the bytes to transfer.
            window_size:  the window the user chose, in segments.
            timeout:      seconds until a retransmission.
            control:      the congestion control algorithm.
            max_msg_size: the largest payload the server accepts now (from SYN/ACK).
            rwnd:         the window the server announced (from SYN/ACK).
            log:          called as log(event, **fields) on every event.
        """
        self.max_msg_size = max_msg_size
        self.base = 0                                # the oldest segment without an ACK
        self.next_seq = 0                            # the number of the next new segment
        self.timer_ends: Optional[float] = None      # None = the timer is off
        self.retransmissions = 0                     # two counters for the summary
        self.timeouts = 0
        self._data = data
        self._cut = 0                                # data[:_cut] is already in segments
        self._in_flight: Dict[int, _Segment] = {}    # base .. next_seq - 1
        self._window_size = window_size
        self._rwnd = rwnd
        self._timeout = timeout
        self._control = control
        self._log = log
        self._duplicate_acks = 0
        # After a loss we are "in recovery" until everything that was in flight at
        # that moment is acknowledged. All the holes found until then belong to
        # the same congestion event, so the window is cut only once.
        self._recovery_ends = -1

    @property
    def window(self) -> int:
        """How many segments may be in flight: the smallest of the three limits."""
        return min(self._window_size, self._rwnd, self._control.window())

    @property
    def done(self) -> bool:
        """True when every byte was sent and acknowledged."""
        return self._cut == len(self._data) and not self._in_flight

    # ------------------------------------------------------------ sending ---
    def new_packets(self, now: float) -> List[Packet]:
        """
        Cut and send new segments, as many as the window allows.

        A segment is cut only when it is sent for the first time, so it always
        has the size the server allows at that moment.

            while there is data left, and fewer segments in flight than the window:
                cut the next max_msg_size bytes
                remember them as segment next_seq, until they are acknowledged
                next_seq += 1, and send the segment

        Args:
            now: the current time.
        Returns:
            The packets to put on the network (empty if the window is full).
        """
        packets: List[Packet] = []
        while self._cut < len(self._data) and self.next_seq - self.base < self.window:
            payload = self._data[self._cut:self._cut + self.max_msg_size]
            self._cut += len(payload)
            self._in_flight[self.next_seq] = _Segment(payload, first_sent_at=now, sent_at=now)
            self.next_seq += 1
            packets += self._transmit(self.next_seq - 1, "new", now)
        return packets

    def _transmit(self, seq: int, reason: str, now: float) -> List[Packet]:
        """
        Send one segment, for the first time or again.

        If the server lowered the maximum size after this segment was cut, the
        segment is too big now. It keeps its number (later segments already have
        the next ones) and goes out in several parts, each small enough.

            count this attempt, and start the timer if it is off
            cut the segment into pieces of max_msg_size (almost always there is one)
            make one packet of every piece: "part 1 of 3" only if there are several

        Args:
            seq:    the segment.
            reason: why it is sent now, for the log.
            now:    the current time.
        Returns:
            One packet, or one per part.
        """
        segment = self._in_flight[seq]
        segment.attempts += 1
        segment.sent_at = now
        if segment.attempts > 1:
            self.retransmissions += 1
        if self.timer_ends is None:
            self._restart_timer(now)

        size = self.max_msg_size
        pieces = [segment.payload[start:start + size]
                  for start in range(0, len(segment.payload), size)]
        packets = []
        for number, piece in enumerate(pieces, start=1):
            part, parts = (number, len(pieces)) if len(pieces) > 1 else (None, None)
            packets.append(Packet(seq, segment.attempts, piece, part, parts))
            self._log("SEND", type=DATA, seq=seq, attempt=segment.attempts, len=len(piece),
                      reason=reason, window=self.window, in_flight=self.next_seq - self.base,
                      max_msg_size=size, **({"part": part, "parts": parts} if part else {}))
        return packets

    def _restart_timer(self, now: float) -> None:
        """
        Give the oldest segment without an ACK a full timeout, starting now.

        Args:
            now: the current time.
        """
        self.timer_ends = now + self._timeout

    # --------------------------------------------------------------- ACKs ---
    def on_ack(self, ack: int, now: float, max_msg_size: Optional[int] = None) -> List[Packet]:
        """
        Handle one ACK.

            ack >= next_seq   this segment was never sent: ignore
            ack <  base - 1   old, a later ACK already covered it: ignore
            ack == base - 1   duplicate: the server still waits for base
            otherwise         new: the window moves forward

        Args:
            ack:          the highest segment the server has with nothing missing before it.
            now:          the current time.
            max_msg_size: the size the server allows from now on (None = no change).
        Returns:
            Segments to send again. New segments come from new_packets().
        """
        if ack >= self.next_seq:
            self._log("RECEIVED", type=ACK, ack=ack, status="never sent")
            return []
        if ack < self.base - 1:
            self._log("RECEIVED", type=ACK, ack=ack, status="old")
            return []
        if ack == self.base - 1:
            self._duplicate_acks += 1
            self._log("RECEIVED", type=ACK, ack=ack, status="duplicate", count=self._duplicate_acks)
            self._set_max_msg_size(max_msg_size, ack)
            return self._on_duplicate_ack(now)
        rtt = self._measure_rtt(ack, now)
        self._log("RECEIVED", type=ACK, ack=ack, status="new",
                  rtt_ms=None if rtt is None else round(rtt * 1000, 3))
        self._set_max_msg_size(max_msg_size, ack)
        return self._on_new_ack(ack, rtt, now)

    def _set_max_msg_size(self, size: Optional[int], ack: int) -> None:
        """
        Follow the size that came with an ACK.

        Args:
            size: the largest payload the server accepts from now on (None = this
                  ACK has no size, so nothing changes).
            ack:  the number of that ACK, for the log.
        """
        if size is not None and size != self.max_msg_size:
            self._log("MAX_MSG_SIZE", old=self.max_msg_size, new=size, ack=ack)
            self.max_msg_size = size

    def _on_duplicate_ack(self, now: float) -> List[Packet]:
        """
        The server got something, but not the segment it is waiting for.

        The third duplicate means base was lost: send it again now. During a
        recovery the duplicates are expected and tell nothing new.

        Args:
            now: the current time.
        Returns:
            The lost segment, to send again.
        """
        in_recovery = self.base <= self._recovery_ends
        if self._duplicate_acks != DUPLICATE_ACKS_FOR_LOSS or in_recovery or not self._in_flight:
            return []
        self._log("LOSS", seq=self.base, cause="3 duplicate ACKs")
        self._recovery_ends = self.next_seq - 1
        self._control.on_loss(self.base, now)
        return self._retransmit("duplicate ACKs", now)

    def _on_new_ack(self, ack: int, rtt: Optional[float], now: float) -> List[Packet]:
        """
        Move the window: everything up to `ack` arrived.

            forget the acknowledged segments, base = ack + 1
            move the timer to the new oldest segment (or stop it)
            still in recovery: base is the next hole, send it again right away
            otherwise:         let the congestion window grow

        Args:
            ack: the ACK number.
            rtt: the round trip time measured with this ACK (None = not measured).
            now: the current time.
        Returns:
            The next lost segment of the same recovery, to send again.
        """
        for seq in range(self.base, ack + 1):
            del self._in_flight[seq]
        self.base = ack + 1
        self._duplicate_acks = 0
        self.timer_ends = None
        if self._in_flight:
            self._restart_timer(now)
        if self.base <= self._recovery_ends:
            return self._retransmit("next hole", now)
        self._control.on_ack(ack, now, rtt, self.next_seq)
        return []

    def _measure_rtt(self, ack: int, now: float) -> Optional[float]:
        """
        The round trip time of the segment this ACK is about.

        When one of the acknowledged segments was sent more than once there is
        no measurement (Karn's algorithm): we cannot tell which copy the ACK
        answers, and the later segments waited at the server for the missing one.

        Args:
            ack: a new ACK, before the window moved.
            now: the current time.
        Returns:
            Seconds, or None.
        """
        if any(self._in_flight[seq].attempts > 1 for seq in range(self.base, ack + 1)):
            return None
        return now - self._in_flight[ack].sent_at

    # ------------------------------------------------ timeout and sending again
    def on_timeout(self, now: float) -> List[Packet]:
        """
        The timer ran out: send the oldest segment again.

            the segment was sent too many times already: give up
            everything in flight now belongs to this loss (a new recovery)
            the congestion window goes back to 1
            send the oldest segment again, with a full timeout

        Args:
            now: the current time.
        Returns:
            The packets to put on the network.
        Raises:
            GaveUp: if the segment was sent too many times already.
        """
        self.timeouts += 1
        self._log("TIMEOUT", type=DATA, seq=self.base, timeout_s=self._timeout)
        oldest = self._in_flight[self.base]
        if is_hopeless(oldest.attempts, now - oldest.first_sent_at):
            raise GaveUp(f"M{self.base} was sent {oldest.attempts} times without an ACK")
        self._duplicate_acks = 0
        self._recovery_ends = self.next_seq - 1
        self._control.on_timeout(self.base, now)
        return self._retransmit("timeout", now)

    def _retransmit(self, reason: str, now: float) -> List[Packet]:
        """
        Send the oldest segment again and give it a full timeout.

        Args:
            reason: why it is sent again, for the log.
            now:    the current time.
        Returns:
            The packets to put on the network.
        """
        self._restart_timer(now)
        return self._transmit(self.base, reason, now)
