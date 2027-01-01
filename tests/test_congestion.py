# tests/test_congestion.py
"""
Tests for congestion.py. Time is a plain number we pass in, so a test can
"wait" several seconds without sleeping.
"""
import pytest

from congestion import Compound, Cubic, make_congestion_control

LARGE = 1000            # a max_window that never gets in the way


class Recorder:
    """Collects the window changes the algorithm reports."""

    def __init__(self):
        """Starts with no changes."""
        self.changes = []

    def __call__(self, **change):
        """Keep one change."""
        self.changes.append(change)


def send_acks(control, count, start=0.0, step=0.01, rtt=0.05, first_ack=0):
    """
    Feed ACKs to a controller, with about one window in flight.

    Args:
        control: the congestion control.
        count: how many ACKs.
        start: the time before the first one.
        step: seconds between two ACKs.
        rtt: the round trip time that every ACK measures.
        first_ack: the number of the first one.
    Returns:
        The time of the last ACK.
    """
    now = start
    for ack in range(first_ack, first_ack + count):
        now += step
        control.on_ack(ack, now, rtt, next_seq=ack + 1 + control.window())
    return now


def grown_to(algorithm, window, recorder=None):
    """A controller whose slow start brought cwnd exactly to `window`."""
    control = algorithm(LARGE, recorder)
    send_acks(control, window - 2)
    assert control.window() == window
    return control


# ----------------------------------------------------- both: slow start ------
@pytest.mark.parametrize("algorithm", [Cubic, Compound])
def test_starts_with_two_packets_and_adds_one_per_ack(algorithm):
    control = algorithm(LARGE)
    assert control.window() == 2
    send_acks(control, 2)                # one round trip: both packets were acknowledged
    assert control.window() == 4
    send_acks(control, 4)                # next round trip: the window doubled again
    assert control.window() == 8


@pytest.mark.parametrize("algorithm", [Cubic, Compound])
def test_the_window_never_passes_the_limit(algorithm):
    control = algorithm(6)
    send_acks(control, 500)
    assert control.window() == 6


@pytest.mark.parametrize("algorithm", [Cubic, Compound])
def test_limit_of_one_packet_survives_every_event(algorithm):
    control = algorithm(1)
    assert control.window() == 1
    control.on_timeout(seq=0, now=1.0)
    control.on_loss(seq=0, now=2.0)
    send_acks(control, 50, start=2.0)
    assert control.window() == 1


# --------------------------------------------------------------- CUBIC -------
def test_cubic_loss_keeps_70_percent_and_remembers_wmax():
    control = grown_to(Cubic, 10)
    control.on_loss(seq=9, now=5.0)
    assert control.cwnd == pytest.approx(7.0)
    assert control.w_max == 10
    assert control.k == pytest.approx((10 * 0.3 / 0.4) ** (1 / 3))


def test_cubic_target_is_the_formula_of_the_cubic_function():
    control = grown_to(Cubic, 10)
    control.on_loss(seq=9, now=5.0)
    assert control.target(5.0) == pytest.approx(7.0)                          # W(0) = 0.7 Wmax
    assert control.target(5.0 + control.k) == pytest.approx(10.0)             # W(K) = Wmax
    assert control.target(5.0 + control.k + 2) == pytest.approx(10 + 0.4 * 8)


def test_cubic_window_follows_the_target():
    control = grown_to(Cubic, 10)
    control.on_loss(seq=9, now=5.0)
    now = send_acks(control, 300, start=5.0)
    assert control.cwnd == pytest.approx(control.target(now), abs=0.2)


def test_cubic_grows_fast_then_flat_near_wmax_then_fast_again():
    control = grown_to(Cubic, 20)
    control.on_loss(seq=19, now=0.0)
    back_at_wmax = control.k

    def growth_between(start, end):
        """How much the window grows from `start` to `end`."""
        before = control.cwnd
        send_acks(control, round((end - start) / 0.01), start=start)
        return control.cwnd - before

    leaving_the_loss = growth_between(0.0, 0.5)
    growth_between(0.5, back_at_wmax - 0.25)
    near_wmax = growth_between(back_at_wmax - 0.25, back_at_wmax + 0.25)
    growth_between(back_at_wmax + 0.25, 2 * back_at_wmax - 0.5)
    past_wmax = growth_between(2 * back_at_wmax - 0.5, 2 * back_at_wmax)
    assert near_wmax < 0.2
    assert leaving_the_loss > 5 * near_wmax and past_wmax > 5 * near_wmax


def test_cubic_timeout_returns_to_one_packet_and_slow_start():
    control = grown_to(Cubic, 10)
    control.on_timeout(seq=9, now=5.0)
    assert control.window() == 1
    assert control.w_max == 10 and control.ssthresh == pytest.approx(7.0)
    send_acks(control, 3, start=5.0)
    assert control.window() == 4             # +1 per ACK again
    send_acks(control, 4, start=5.03)
    assert control.cwnd == pytest.approx(7.0, abs=0.1)      # slow start ends at ssthresh


def test_a_second_timeout_of_the_same_packet_keeps_wmax():
    control = grown_to(Cubic, 10)
    control.on_timeout(seq=9, now=5.0)
    control.on_timeout(seq=9, now=6.0)
    assert control.w_max == 10 and control.ssthresh == pytest.approx(7.0)


def test_cubic_without_any_loss_keeps_growing_after_slow_start():
    control = Cubic(LARGE)
    now = send_acks(control, 62)
    assert control.cwnd == 64                # ssthresh
    send_acks(control, 200, start=now)
    assert control.cwnd > 65


# ------------------------------------------------------------ Compound -------
def compound_after_slow_start(window=16, recorder=None):
    """A Compound controller in congestion avoidance (one loss ended slow start)."""
    control = grown_to(Compound, 2 * window, recorder)
    control.on_loss(seq=0, now=1.0)
    assert control.window() == window and control.dwnd == 0
    return control


def test_compound_delay_window_is_off_during_slow_start():
    control = grown_to(Compound, 30)
    assert control.dwnd == 0


def test_compound_grows_dwnd_once_per_round_trip_while_the_queue_is_empty():
    recorder = Recorder()
    control = compound_after_slow_start(16, recorder)
    recorder.changes.clear()
    # 17 packets in flight: the first 17 ACKs belong to one round trip
    for ack in range(100, 117):
        control.on_ack(ack, now=2.0, rtt=0.05, next_seq=117)
    dwnd_values = {change["dwnd"] for change in recorder.changes}
    assert len(dwnd_values) == 1                                   # changed only once
    assert control.dwnd == pytest.approx(0.5 * 16.06 ** 0.75 - 1, abs=0.01)
    assert control.cwnd == pytest.approx(17, abs=0.15)             # +1 per round trip, like Reno


def test_compound_shrinks_dwnd_when_the_delay_grows_without_any_loss():
    control = compound_after_slow_start(16)
    send_acks(control, 100, start=2.0, rtt=0.05, first_ack=100)    # empty queue
    before = control.dwnd
    assert before > 0
    # RTT doubles: half of the packets in flight are waiting in a queue
    send_acks(control, 60, start=4.0, rtt=0.10, first_ack=200)
    assert control.dwnd < before
    assert control.diff >= control.GAMMA


def test_compound_diff_is_the_formula():
    control = compound_after_slow_start(16)
    control.on_ack(100, now=2.0, rtt=0.05, next_seq=117)
    control.on_ack(117, now=2.1, rtt=0.08, next_seq=134)
    window = 16 + 1 / 16 + control.ALPHA * (16 + 1 / 16) ** 0.75 - 1       # after the first ACK
    window += 1 / window
    assert control.diff == pytest.approx((window / 0.05 - window / 0.08) * 0.05, abs=0.01)


def test_compound_loss_halves_the_whole_window():
    control = compound_after_slow_start(16)
    control.cwnd, control.dwnd = 10.0, 6.0
    control.on_loss(seq=1, now=3.0)
    assert (control.cwnd, control.dwnd) == (5.0, 3.0)


def test_compound_timeout_resets_dwnd():
    control = compound_after_slow_start(16)
    control.cwnd, control.dwnd = 10.0, 6.0
    control.on_timeout(seq=1, now=3.0)
    assert (control.cwnd, control.dwnd) == (1.0, 0.0)
    assert control.ssthresh == pytest.approx(8.0)


def test_compound_ignores_acks_without_an_rtt_measurement():
    control = compound_after_slow_start(16)
    control.on_ack(100, now=2.0, rtt=0.05, next_seq=117)
    control.on_ack(117, now=2.1, rtt=None, next_seq=134)     # ACK of a retransmitted packet
    assert control.base_rtt == 0.05 and control.rtt == 0.05


# ---------------------------------------------------- the log of changes -----
def test_every_change_is_reported_with_old_new_cause_and_number():
    recorder = Recorder()
    control = Cubic(LARGE, recorder)
    control.on_ack(0, 0.1, 0.05, next_seq=2)
    control.on_loss(seq=1, now=0.2)
    control.on_timeout(seq=1, now=1.2)
    first, second, third = recorder.changes
    assert (first["old"], first["new"], first["cause"], first["ack"]) == (2, 3, "slow start", 0)
    assert (second["old"], second["new"], second["cause"], second["seq"]) == (3, 2.1, "loss", 1)
    assert (third["old"], third["new"], third["cause"], third["seq"]) == (2.1, 1, "timeout", 1)


def test_compound_reports_rtt_cwnd_and_dwnd_separately():
    recorder = Recorder()
    control = compound_after_slow_start(16, recorder)
    control.on_ack(100, now=2.0, rtt=0.0625, next_seq=117)
    change = recorder.changes[-1]
    assert change["rtt_ms"] == 62.5 and change["base_rtt_ms"] == 50.0
    assert change["new"] == pytest.approx(change["cwnd"] + change["dwnd"], abs=0.01)


def test_an_event_that_changes_nothing_is_not_reported():
    recorder = Recorder()
    control = Cubic(4, recorder)
    send_acks(control, 50)
    assert [change["new"] for change in recorder.changes] == [3, 4]


def test_choosing_the_algorithm_by_name():
    assert isinstance(make_congestion_control("cubic", 64), Cubic)
    assert isinstance(make_congestion_control("compound", 64), Compound)
