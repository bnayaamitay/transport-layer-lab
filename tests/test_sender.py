# tests/test_sender.py
"""
Tests for sender.py: cutting the data, the sliding window, the timer and
retransmissions. No sockets, and time is a number the test passes in.
"""
import pytest

from congestion import CongestionControl, Cubic
from sender import MAX_ATTEMPTS, MIN_PATIENCE, GaveUp, Sender


class SteadyWindow(CongestionControl):
    """A congestion window that never changes, so a test sees only the sliding window."""

    def __init__(self, size=1000):
        """
        Args:
            size: the window, in packets.
        """
        super().__init__(size)
        self.size = size
        self.events = []              # what the sender reported, in order
        self.rtts = []

    def total(self):
        """Always the same window."""
        return self.size

    def on_ack(self, ack, now, rtt, next_seq):
        """Remember the ACK and the round trip time."""
        self.events.append(("ack", ack))
        self.rtts.append(rtt)

    def on_loss(self, seq, now):
        """Remember the lost segment."""
        self.events.append(("loss", seq))

    def on_timeout(self, seq, now):
        """Remember the segment whose timer ran out."""
        self.events.append(("timeout", seq))


def make_sender(data=b"x" * 200, window=4, timeout=1.0, control=None, size=20, rwnd=64, log=None):
    """
    A sender for a test.

    Args:
        data, window, timeout, control, size, rwnd: see Sender. Without `control`, the
            congestion window is so large that it never limits.
        log: called on every event (None = nobody wants the log).
    Returns:
        The Sender.
    """
    options = {} if log is None else {"log": log}
    return Sender(data, window, timeout, control or SteadyWindow(), size, rwnd, **options)


def numbers(packets):
    """The segment numbers of some packets."""
    return [packet.seq for packet in packets]


# ------------------------------------------------------- cutting the data ----
def test_80_bytes_with_a_size_of_20_become_m0_to_m3():
    data = bytes(range(80))
    packets = make_sender(data).new_packets(now=0.0)
    assert numbers(packets) == [0, 1, 2, 3]
    assert [packet.payload for packet in packets] == [data[0:20], data[20:40], data[40:60], data[60:80]]
    assert all(packet.attempt == 1 and packet.parts is None for packet in packets)


def test_the_last_segment_holds_what_is_left():
    packets = make_sender(b"x" * 45).new_packets(now=0.0)
    assert [len(packet.payload) for packet in packets] == [20, 20, 5]


def test_empty_data_needs_no_segments():
    sender = make_sender(b"")
    assert sender.done and sender.new_packets(now=0.0) == []


# --------------------------------------------------------- sliding window ----
def test_only_a_full_window_is_sent_and_an_ack_lets_the_next_one_out():
    sender = make_sender(window=4)
    assert numbers(sender.new_packets(0.0)) == [0, 1, 2, 3]
    assert sender.new_packets(0.0) == []
    sender.on_ack(0, now=0.1)
    assert numbers(sender.new_packets(0.1)) == [4]
    sender.on_ack(3, now=0.2)                       # one ACK for M1, M2 and M3
    assert numbers(sender.new_packets(0.2)) == [5, 6, 7]


@pytest.mark.parametrize("window_size, rwnd, congestion, expected", [
    (3, 64, 1000, 3), (100, 5, 1000, 5), (100, 64, 2, 2)])
def test_the_smallest_limit_decides(window_size, rwnd, congestion, expected):
    sender = make_sender(window=window_size, rwnd=rwnd, control=SteadyWindow(congestion))
    assert sender.window == expected
    assert len(sender.new_packets(0.0)) == expected


def test_done_only_after_the_last_ack():
    sender = make_sender(b"x" * 40)
    sender.new_packets(0.0)
    sender.on_ack(0, now=0.1)
    assert not sender.done
    sender.on_ack(1, now=0.2)
    assert sender.done


def test_old_and_impossible_acks_change_nothing():
    sender = make_sender(window=4)
    sender.new_packets(0.0)
    sender.on_ack(2, now=0.1)
    timer = sender.timer_ends
    assert sender.on_ack(0, now=0.5) == []           # old: M0 was already covered by ACK 2
    assert sender.on_ack(9, now=0.5) == []           # M9 was never sent
    assert sender.base == 3 and sender.timer_ends == timer


# --------------------------------------------------------------- the timer ---
def test_one_timer_for_the_oldest_segment():
    sender = make_sender(window=4, timeout=1.0)
    assert sender.timer_ends is None
    sender.new_packets(0.0)
    assert sender.timer_ends == 1.0
    sender.on_ack(0, now=0.4)                        # M1 is the oldest now: a full timeout for it
    assert sender.timer_ends == pytest.approx(1.4)
    sender.new_packets(0.5)                          # sending more does not touch the timer
    assert sender.timer_ends == pytest.approx(1.4)
    sender.on_ack(0, now=0.6)                        # neither does a duplicate ACK
    assert sender.timer_ends == pytest.approx(1.4)


def test_the_timer_stops_when_nothing_is_in_flight():
    sender = make_sender(b"x" * 20)
    sender.new_packets(0.0)
    sender.on_ack(0, now=0.1)
    assert sender.timer_ends is None


def test_timeout_sends_only_the_oldest_segment_again_and_restarts_the_timer():
    sender = make_sender(window=4, timeout=1.0)
    first = sender.new_packets(0.0)
    again = sender.on_timeout(now=1.0)
    assert numbers(again) == [0]
    assert again[0].attempt == 2 and again[0].payload == first[0].payload
    assert sender.timer_ends == 2.0


def test_gives_up_when_nothing_ever_arrives():
    sender = make_sender(timeout=1.0)
    sender.new_packets(0.0)
    for attempt in range(1, MAX_ATTEMPTS):
        sender.on_timeout(now=float(attempt))
    with pytest.raises(GaveUp, match="M0"):
        sender.on_timeout(now=float(MAX_ATTEMPTS))


def test_a_very_short_timeout_does_not_give_up_before_an_ack_can_arrive():
    sender = make_sender(timeout=0.001)
    sender.new_packets(0.0)
    for attempt in range(1, 5 * MAX_ATTEMPTS):
        sender.on_timeout(now=attempt * 0.001)
    with pytest.raises(GaveUp):
        sender.on_timeout(now=MIN_PATIENCE)


# --------------------------------------------- duplicate ACKs and recovery ---
def test_the_third_duplicate_ack_sends_the_missing_segment_once():
    control = SteadyWindow()
    sender = make_sender(window=8, control=control)
    sender.new_packets(0.0)
    sender.on_ack(0, now=0.1)                        # M1 is lost, M2.. arrive
    assert sender.on_ack(0, now=0.1) == []
    assert sender.on_ack(0, now=0.1) == []
    assert numbers(sender.on_ack(0, now=0.1)) == [1]
    assert sender.on_ack(0, now=0.1) == []           # the 4th and 5th say nothing new
    assert sender.on_ack(0, now=0.1) == []
    assert control.events == [("ack", 0), ("loss", 1)]


def test_losing_the_very_first_segment():
    sender = make_sender(window=4)
    sender.new_packets(0.0)
    assert sender.on_ack(-1, now=0.1) == []          # M1 arrived, but M0 did not
    assert sender.on_ack(-1, now=0.1) == []
    assert numbers(sender.on_ack(-1, now=0.1)) == [0]


def test_two_losses_in_one_window_are_one_congestion_event():
    control = SteadyWindow()
    sender = make_sender(window=8, control=control)
    sender.new_packets(0.0)                          # M0..M7; M1 and M4 are lost
    sender.on_ack(0, now=0.1)
    for _ in range(3):
        retransmitted = sender.on_ack(0, now=0.1)
    assert numbers(retransmitted) == [1]
    # M1 arrived, so the ACK moves up to the next hole: M4 is sent again at once
    assert numbers(sender.on_ack(3, now=0.2)) == [4]
    assert sender.on_ack(7, now=0.3) == []
    assert [event for event in control.events if event[0] == "loss"] == [("loss", 1)]
    # the window does not grow while the holes are being filled
    assert control.events == [("ack", 0), ("loss", 1), ("ack", 7)]


def test_a_loss_after_the_recovery_is_a_new_event():
    control = SteadyWindow()
    sender = make_sender(window=6, control=control, data=b"x" * 2000)
    sender.new_packets(0.0)
    for _ in range(3):
        sender.on_ack(-1, now=0.1)
    sender.on_ack(5, now=0.2)
    sender.new_packets(0.2)                          # M6..M11; M6 is lost
    for _ in range(3):
        sender.on_ack(5, now=0.3)
    assert [event for event in control.events if event[0] == "loss"] == [("loss", 0), ("loss", 6)]


def test_after_a_timeout_the_other_holes_are_filled_without_waiting_again():
    control = SteadyWindow()
    sender = make_sender(window=3, control=control)
    sender.new_packets(0.0)                          # M0, M1, M2; M0 and M2 are lost
    sender.on_ack(-1, now=0.1)                       # one duplicate ACK is not enough
    assert numbers(sender.on_timeout(now=1.0)) == [0]
    assert numbers(sender.on_ack(1, now=1.1)) == [2]
    assert control.events == [("timeout", 0)]


# ------------------------------------------------------------------- RTT -----
def test_rtt_is_measured_only_on_segments_that_were_sent_once():
    control = SteadyWindow()
    sender = make_sender(window=2, control=control)
    sender.new_packets(0.0)
    sender.on_ack(0, now=0.05)
    sender.on_timeout(now=1.05)                      # M1 again: which copy will the ACK answer?
    sender.on_ack(1, now=1.10)
    assert control.rtts == [pytest.approx(0.05), None]


# --------------------------------------------------- Dynamic Message Size ----
def test_new_segments_follow_the_size_in_the_acks():
    sender = make_sender(b"x" * 200, window=1, size=20)
    sizes = []
    for ack, new_size in enumerate([20, 50, 7, 7]):
        sizes += [len(packet.payload) for packet in sender.new_packets(0.0)]
        sender.on_ack(ack, now=0.1, max_msg_size=new_size)
    assert sizes == [20, 20, 50, 7]


def test_a_retransmission_is_split_when_the_size_went_down():
    data = bytes(range(60))
    sender = make_sender(data, window=3, size=20)
    sender.new_packets(0.0)                          # M0 is lost
    sender.on_ack(-1, now=0.1, max_msg_size=8)
    parts = sender.on_timeout(now=1.0)
    assert [(part.seq, part.attempt, part.part, part.parts) for part in parts] == [
        (0, 2, 1, 3), (0, 2, 2, 3), (0, 2, 3, 3)]
    assert all(len(part.payload) <= 8 for part in parts)
    assert b"".join(part.payload for part in parts) == data[:20]


def test_the_log_shows_the_ack_before_the_size_it_brought():
    events = []
    sender = make_sender(size=20, log=lambda event, **fields: events.append((event, fields)))
    sender.new_packets(0.0)
    events.clear()
    sender.on_ack(0, now=0.1, max_msg_size=10)
    sender.on_ack(0, now=0.1, max_msg_size=5)
    sender.on_ack(0, now=0.1, max_msg_size=5)                # no change, nothing to log
    assert [event for event, _ in events] == [
        "RECEIVED", "MAX_MSG_SIZE", "RECEIVED", "MAX_MSG_SIZE", "RECEIVED"]
    assert events[1][1] == {"old": 20, "new": 10, "ack": 0}


def test_an_old_ack_does_not_bring_an_old_size_back():
    sender = make_sender(window=4, size=20)
    sender.new_packets(0.0)
    sender.on_ack(2, now=0.1, max_msg_size=10)
    sender.on_ack(1, now=0.2, max_msg_size=20)       # sent earlier, arrived later
    assert sender.max_msg_size == 10


# -------------------------------------------------------------- the log ------
def test_the_log_tells_why_every_segment_was_sent():
    events = []
    sender = make_sender(window=4, log=lambda event, **fields: events.append((event, fields)))
    sender.new_packets(0.0)
    for _ in range(3):
        sender.on_ack(-1, now=0.1)
    sender.on_timeout(now=1.1)
    names = [event for event, _ in events]
    assert names == ["SEND"] * 4 + ["RECEIVED"] * 3 + ["LOSS", "SEND", "TIMEOUT", "SEND"]
    sends = [fields for event, fields in events if event == "SEND"]
    assert [fields["reason"] for fields in sends] == ["new"] * 4 + ["duplicate ACKs", "timeout"]
    assert [fields["in_flight"] for fields in sends[:4]] == [1, 2, 3, 4]
    assert all(fields["window"] == 4 and fields["type"] == "DATA" for fields in sends)
    acks = [fields for event, fields in events if event == "RECEIVED"]
    assert [(fields["type"], fields["status"], fields["count"]) for fields in acks] == [
        ("ACK", "duplicate", 1), ("ACK", "duplicate", 2), ("ACK", "duplicate", 3)]


def test_the_log_names_every_kind_of_ack():
    events = []
    sender = make_sender(window=4, log=lambda event, **fields: events.append((event, fields)))
    sender.new_packets(0.0)
    for ack in (2, 0, 9, 2):
        sender.on_ack(ack, now=0.05)
    acks = [(fields["ack"], fields["status"]) for event, fields in events if event == "RECEIVED"]
    assert acks == [(2, "new"), (0, "old"), (9, "never sent"), (2, "duplicate")]


def test_counts_for_the_summary():
    sender = make_sender(window=4)
    sender.new_packets(0.0)
    assert (sender.retransmissions, sender.timeouts) == (0, 0)
    sender.on_timeout(now=1.0)
    for _ in range(3):
        sender.on_ack(0, now=1.1)
    assert (sender.next_seq, sender.retransmissions, sender.timeouts) == (4, 2, 1)


def test_works_with_a_real_congestion_window():
    sender = make_sender(b"x" * 2000, window=64, control=Cubic(64))
    assert len(sender.new_packets(0.0)) == 2          # the initial cwnd
    sender.on_ack(0, now=0.05)
    sender.on_ack(1, now=0.05)
    assert len(sender.new_packets(0.05)) == 4         # doubled after one round trip
