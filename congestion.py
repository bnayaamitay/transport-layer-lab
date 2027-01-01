# congestion.py
"""
Congestion control: CUBIC and Compound TCP.

Both classes answer one question: how many packets may be in flight (sent and
not acknowledged yet) right now? The sender tells them what happened:

    on_ack()      an ACK moved the window forward     -> the window may grow
    on_loss()     three duplicate ACKs arrived        -> one packet was lost
    on_timeout()  the retransmission timer ran out    -> serious congestion

Windows are counted in packets. They are decimal numbers, because in congestion
avoidance the window grows by a fraction of a packet per ACK; window() rounds
down. Times are in seconds.

The difference between the two:

    CUBIC     looks only at losses. After a loss the window grows as a function
              of the TIME since that loss: quickly at first, almost flat near the
              size where the loss happened (Wmax), then quickly again.
    Compound  looks at losses AND at the delay. A second window, dwnd, grows
              while the round trip time stays low and shrinks when it rises,
              even if nothing was lost. It changes once per ROUND TRIP.
"""
from typing import Any, Callable, Dict, Optional

INITIAL_WINDOW = 2          # packets
INITIAL_SSTHRESH = 64       # high on purpose, so only a loss ends slow start

RecordChange = Callable[..., None]


def _ignore(**change: Any) -> None:
    """
    Default for `record`: do nothing, because nobody wants the log.

    Args:
        change: the change of the window.
    """


def _to_ms(seconds: Optional[float]) -> Optional[float]:
    """
    Seconds -> milliseconds, for the log.

    Args:
        seconds: a time, or None if it was not measured yet.
    Returns:
        Milliseconds with 3 digits after the point, or None.
    """
    return None if seconds is None else round(seconds * 1000, 3)


class CongestionControl:
    """What both algorithms share: cwnd, ssthresh, the limit and the log of changes."""

    name = ""

    def __init__(self, max_window: int, record: Optional[RecordChange] = None):
        """
        Args:
            max_window: the window never grows above this many packets. The
                        sender cannot use more anyway (window_size and rwnd
                        limit it), and growing without using it means nothing.
            record:     called as record(old=..., new=..., cause=..., ack= or seq=...,
                        plus the algorithm's own variables) on every change.
        """
        self.max_window = max_window
        self.cwnd = float(min(INITIAL_WINDOW, max_window))
        self.ssthresh = float(INITIAL_SSTHRESH)
        self._record = record or _ignore

    def total(self) -> float:
        """
        The whole send window.

        Returns:
            Packets, as a decimal number.
        """
        return self.cwnd

    def window(self) -> int:
        """
        How many packets may be in flight now.

        Returns:
            total() rounded down, but at least 1.
        """
        return max(int(self.total()), 1)

    def details(self) -> Dict[str, Any]:
        """
        The algorithm's variables, for the log.

        Returns:
            name -> value, with 3 digits after the point.
        """
        raise NotImplementedError

    def on_ack(self, ack: int, now: float, rtt: Optional[float], next_seq: int) -> None:
        """
        An ACK moved the window forward.

        Args:
            ack:      the ACK number.
            now:      the current time.
            rtt:      the round trip time measured with this ACK. None when it
                      cannot be measured (the packet was sent more than once).
            next_seq: the number of the next new packet.
        """
        raise NotImplementedError

    def on_loss(self, seq: int, now: float) -> None:
        """
        Three duplicate ACKs: one packet was lost, but later ones still arrive.

        Args:
            seq: the lost packet.
            now: the current time.
        """
        raise NotImplementedError

    def on_timeout(self, seq: int, now: float) -> None:
        """
        The timer of a packet ran out: nothing gets through.

        Args:
            seq: the packet.
            now: the current time.
        """
        raise NotImplementedError

    def _report(self, before: tuple, cause: str, **number: int) -> None:
        """
        Record a change, unless nothing really changed.

        Args:
            before: what _snapshot() returned before the event.
            cause:  the event, e.g. "slow start" or "timeout".
            number: ack=... or seq=..., whichever the event is about.
        """
        if self._snapshot() != before:
            self._record(old=round(before[0], 3), new=round(self.total(), 3), cause=cause,
                         **number, **self.details())

    def _snapshot(self) -> tuple:
        """
        The values whose change is worth a log line.

        Returns:
            A tuple. The first value is always the whole window.
        """
        return (self.total(),)


# ======================================================================
# CUBIC
# ======================================================================
class Cubic(CongestionControl):
    """
    CUBIC. After a congestion event the window follows

        W(t) = C * (t - K)^3 + Wmax          K = cbrt(Wmax * (1 - BETA) / C)

    where t is the time since that event, Wmax is the window just before it, and
    K is the moment when the window is back at Wmax. At t = 0 the formula gives
    exactly BETA * Wmax, the window right after the cut, so there is no jump.
    """

    name = "cubic"
    C = 0.4             # how fast the cubic function grows
    BETA = 0.7          # a loss keeps 70% of the window

    def __init__(self, max_window: int, record: Optional[RecordChange] = None):
        """Args: see CongestionControl."""
        super().__init__(max_window, record)
        self.w_max: Optional[float] = None         # the window before the last congestion event
        self.k = 0.0                               # K: seconds until the window is back at Wmax
        self.epoch_start: Optional[float] = None   # when that event happened (t = 0)

    def target(self, now: float) -> float:
        """
        W(t): the window the cubic function wants at this moment.

        Args:
            now: the current time.
        Returns:
            Packets, as a decimal number.
        """
        elapsed = now - self.epoch_start           # t in the formula
        return self.C * (elapsed - self.k) ** 3 + self.w_max

    def on_ack(self, ack: int, now: float, rtt: Optional[float], next_seq: int) -> None:
        """
        Grow the window.

            cwnd < ssthresh  slow start: +1 packet per ACK (doubles every round trip)
            otherwise        congestion avoidance: close the gap to W(t) by adding
                             gap / cwnd per ACK. A full window of ACKs adds the
                             whole gap, so cwnd reaches the target within one round
                             trip and never jumps to it with a single ACK.

        Args: see CongestionControl.on_ack().
        """
        before = self._snapshot()
        if self.cwnd < self.ssthresh:
            self.cwnd = min(self.cwnd + 1, self.ssthresh)
            cause = "slow start"
        else:
            if self.epoch_start is None:           # slow start ended without any loss
                self.w_max, self.k, self.epoch_start = self.cwnd, 0.0, now
            gap = self.target(now) - self.cwnd
            self.cwnd += max(gap, 0.0) / self.cwnd
            cause = "congestion avoidance"
        self.cwnd = min(self.cwnd, self.max_window)
        self._report(before, cause, ack=ack)

    def on_loss(self, seq: int, now: float) -> None:
        """
        Remember Wmax, keep 70% of the window and start a new cubic curve.

        Args: see CongestionControl.on_loss().
        """
        before = self._snapshot()
        self._start_epoch(now)
        self.cwnd = max(self.BETA * self.cwnd, 1.0)
        self._report(before, "loss", seq=seq)

    def on_timeout(self, seq: int, now: float) -> None:
        """
        Remember Wmax and go back to one packet. Slow start then climbs to 70% of Wmax.

        Args: see CongestionControl.on_timeout().
        """
        before = self._snapshot()
        self._start_epoch(now)
        self.cwnd = 1.0
        self._report(before, "timeout", seq=seq)

    def _start_epoch(self, now: float) -> None:
        """
        Start measuring t from now, with a new Wmax, ssthresh and K.

        When cwnd is already 1, this is another timeout of the same packet. It
        is the same congestion event, so Wmax and ssthresh stay as they are.
        Otherwise Wmax would become 1 and the window would forget how large it
        can be.

        Args:
            now: the time of the congestion event.
        """
        if self.w_max is None or self.cwnd > 1:
            self.w_max = self.cwnd
            self.ssthresh = max(self.BETA * self.cwnd, 2.0)
        self.k = (self.w_max * (1 - self.BETA) / self.C) ** (1 / 3)
        self.epoch_start = now

    def details(self) -> Dict[str, Any]:
        """
        cwnd, ssthresh, Wmax and K, for the log.

        Returns: see CongestionControl.details().
        """
        return {"cwnd": round(self.cwnd, 3), "ssthresh": round(self.ssthresh, 3),
                "w_max": None if self.w_max is None else round(self.w_max, 3),
                "k": round(self.k, 3)}


# ======================================================================
# Compound TCP
# ======================================================================
class Compound(CongestionControl):
    """
    Compound TCP. The send window is the sum of two windows:

        cwnd  based on losses, like classic TCP Reno: +1 packet per round trip,
              half after a loss
        dwnd  based on the delay: estimates how many of our packets wait in the
              queue on the way, and changes once per round trip

    The estimate:

        Expected = window / baseRTT     the rate if no packet had to wait
        Actual   = window / RTT         the rate we really get
        diff     = (Expected - Actual) * baseRTT      packets waiting in the queue

    The shape of the formulas is from the Compound TCP paper. The paper uses
    ALPHA = 1/8 and GAMMA = 30, for windows of hundreds of packets. Our window is
    at most 64, and with those values dwnd would stay 0 below 16 packets and never
    see a "long" queue. ALPHA and GAMMA are therefore scaled to small windows.
    """

    name = "compound"
    ALPHA = 0.5         # how fast dwnd grows
    POWER = 0.75        # dwnd grows by ALPHA * window^POWER - 1 per round trip
    GAMMA = 3           # packets in the queue that count as congestion
    ZETA = 1.0          # how strongly dwnd shrinks when the queue is long
    BETA = 0.5          # a loss keeps half of the window

    def __init__(self, max_window: int, record: Optional[RecordChange] = None):
        """Args: see CongestionControl."""
        super().__init__(max_window, record)
        self.dwnd = 0.0
        self.rtt: Optional[float] = None           # the last measurement
        self.base_rtt: Optional[float] = None      # the lowest measurement so far
        self.diff = 0.0
        self.round_end = 0                         # the ACK of this packet ends the round trip

    def total(self) -> float:
        """
        cwnd + dwnd, but not above the limit.

        Returns:
            Packets, as a decimal number.
        """
        return min(self.cwnd + self.dwnd, self.max_window)

    def on_ack(self, ack: int, now: float, rtt: Optional[float], next_seq: int) -> None:
        """
        Grow or shrink the window.

            cwnd < ssthresh  slow start: +1 packet per ACK, dwnd is not used
            otherwise        cwnd grows by 1 / window per ACK (+1 per round trip),
                             and once per round trip dwnd reacts to the delay
            at the end       cwnd + dwnd is cut to the limit, dwnd first

        A round trip ends with the ACK of the first packet that was sent after
        the round trip began.

        Args: see CongestionControl.on_ack().
        """
        before = self._snapshot()
        if rtt is not None:
            self.rtt = rtt
            self.base_rtt = rtt if self.base_rtt is None else min(self.base_rtt, rtt)
        round_trip_ended = ack >= self.round_end
        if round_trip_ended:
            self.round_end = next_seq

        if self.cwnd < self.ssthresh:
            self.cwnd = min(self.cwnd + 1, self.ssthresh)
            cause = "slow start"
        else:
            self.cwnd += 1 / self.total()
            cause = "congestion avoidance"
            if round_trip_ended and self.rtt is not None:
                cause += self._update_dwnd()
        self.cwnd = min(self.cwnd, self.max_window)
        self.dwnd = min(self.dwnd, self.max_window - self.cwnd)
        self._report(before, cause, ack=ack)

    def _update_dwnd(self) -> str:
        """
        Let the delay-based window react to the last round trip.

            diff < GAMMA   the queue is short: dwnd grows by ALPHA * window^POWER - 1
                           (the 1 is what cwnd already adds in a round trip)
            otherwise      the queue is long: dwnd shrinks by ZETA * diff

        Returns:
            Text to add to the cause of the change in the log.
        """
        window = self.total()
        expected = window / self.base_rtt
        actual = window / self.rtt
        self.diff = (expected - actual) * self.base_rtt
        if self.diff < self.GAMMA:
            self.dwnd += max(self.ALPHA * window ** self.POWER - 1, 0.0)
            return ", low delay"
        self.dwnd = max(self.dwnd - self.ZETA * self.diff, 0.0)
        return ", high delay"

    def on_loss(self, seq: int, now: float) -> None:
        """
        Cut the whole window (cwnd + dwnd) to half.

        Args: see CongestionControl.on_loss().
        """
        before = self._snapshot()
        half_of_total = self.BETA * self.total()
        self.cwnd = max(self.BETA * self.cwnd, 1.0)
        self.dwnd = max(half_of_total - self.cwnd, 0.0)
        self.ssthresh = max(self.cwnd, 2.0)
        self._report(before, "loss", seq=seq)

    def on_timeout(self, seq: int, now: float) -> None:
        """
        Go back to one packet and give up the delay-based window. Slow start then
        climbs to half of the old window. (A window that is already 1 means another
        timeout of the same packet, which keeps the old ssthresh.)

        Args: see CongestionControl.on_timeout().
        """
        before = self._snapshot()
        if self.total() > 1:
            self.ssthresh = max(self.BETA * self.total(), 2.0)
        self.cwnd, self.dwnd = 1.0, 0.0
        self._report(before, "timeout", seq=seq)

    def _snapshot(self) -> tuple:
        """
        cwnd and dwnd can change in opposite directions, so each one counts.

        Returns:
            (the whole window, cwnd, dwnd).
        """
        return self.total(), self.cwnd, self.dwnd

    def details(self) -> Dict[str, Any]:
        """
        cwnd and dwnd separately, the RTT values and the queue estimate, for the log.

        Returns: see CongestionControl.details().
        """
        return {"cwnd": round(self.cwnd, 3), "dwnd": round(self.dwnd, 3),
                "ssthresh": round(self.ssthresh, 3),
                "rtt_ms": _to_ms(self.rtt), "base_rtt_ms": _to_ms(self.base_rtt),
                "diff": round(self.diff, 3)}


ALGORITHMS = {algorithm.name: algorithm for algorithm in (Cubic, Compound)}


def make_congestion_control(name: str, max_window: int,
                            record: Optional[RecordChange] = None) -> CongestionControl:
    """
    Create the algorithm the user chose.

    Args:
        name:       "cubic" or "compound".
        max_window: the largest window, in packets.
        record:     called on every change of the window.
    Returns:
        The new controller.
    """
    return ALGORITHMS[name](max_window, record)
