# tests/test_checks.py
"""
Tests for checks.py. Every check must accept the recorded scenarios, and must notice when
one of them is changed so that it breaks the rule.
"""

import copy
import hashlib

import pytest

from helpers import event, frame, make_run, real_run
import checks
from checks import FAIL, PASS, WARNING

SCENARIOS = ["1_no_loss", "2_controlled_loss", "3_cubic", "4_compound", "5_small_window",
             "6_dynamic_size", "7_lost_handshake"]


def result(run, name):
    """The result of one check."""
    return next(check for check in checks.run_checks(run) if check.name == name)


def frames(check):
    """The frame numbers in the evidence of a check."""
    return [item["frame"] for item in check.evidence]


# ---------------------------------------------------------------------------
# Real runs
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", SCENARIOS)
def test_the_recorded_scenarios_follow_the_rules(name):
    statuses = {check.name: check.status for check in checks.run_checks(real_run(name))}
    expected = dict.fromkeys(statuses, PASS)
    if name == "7_lost_handshake":
        expected["Handshake"] = WARNING            # it worked, but not on the first try
    assert statuses == expected


def test_what_the_checks_say_about_the_small_window_scenario():
    run = real_run("5_small_window")
    assert frames(result(run, "Handshake")) == [1, 2, 3, 4]
    assert "M0 to M3" in result(run, "Sequence numbers").explanation
    timeouts = result(run, "Timeout → retransmission")
    assert "1 timeout" in timeouts.explanation and frames(timeouts) == [8]
    assert "80 bytes" in result(run, "Content").explanation


# ---------------------------------------------------------------------------
# A client with a real bug: recordings of broken_client.py, and nothing was changed in them
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name, broken", [
    ("8_broken_window", {"Window"}),
    # "Window" too: the client moved its window without an ACK, so M3 left too early
    ("9_broken_timeout", {"Sequence numbers", "Window", "Timeout → retransmission", "Content"})])
def test_a_client_with_a_bug_is_noticed(name, broken):
    failed = {check.name for check in checks.run_checks(real_run(name)) if check.status == FAIL}
    assert failed == broken


def test_the_evidence_points_to_the_segment_that_broke_the_window():
    """The congestion window is 2 at the start, so M2, the third segment, is the first mistake."""
    run = real_run("8_broken_window")
    first = result(run, "Window").evidence[0]
    assert "M2: 3 in flight, the limit is 2" in first["what"]
    assert run.raw[first["frame"]]["seq"] == 2


def test_the_evidence_names_the_timeout_that_was_ignored():
    first = result(real_run("9_broken_timeout"), "Timeout → retransmission").evidence[0]
    assert first["what"] == "M1: timeout, but it was not sent again"


# ---------------------------------------------------------------------------
# Changed runs: every change must be noticed by the right check
# ---------------------------------------------------------------------------
def find_frame(name, msg_type, number):
    """The frame of message number `number` (from 0) of one type in a recorded scenario."""
    rows = real_run(name).messages
    return int(rows.loc[rows["type"] == msg_type, "frame"].iloc[number])


def without_frame(number):
    """A change for real_run(): one frame is missing in the capture."""
    return lambda messages: {frame: message for frame, message in messages.items() if frame != number}


def change_message(number, payload=None, **fields):
    """
    A change for real_run(): the message in one frame is different.

    Args:
        number: the frame.
        payload: its new payload (None = no change).
        fields: header fields with their new values.
    Returns:
        A function that gets {frame: Message} and returns it changed.
    """
    def change(messages):
        """The same messages, with a changed copy of one of them."""
        message = copy.deepcopy(messages[number])
        message.fields.update(fields)
        if payload is not None:
            message.payload = payload
        return {**messages, number: message}
    return change


def change_events(name, change, **wanted):
    """
    A change for real_run(): some events of a log are different, or missing.

    Args:
        name: the name of the events.
        change: gets an event and returns the new one (None = remove the event).
        wanted: only events with these values are changed, e.g. cause="loss".
    Returns:
        A function that gets the events of a log and returns them changed.
    """
    def edit(log):
        """The same log, after `change` was applied to the matching events."""
        result = []
        for entry in log:
            if entry["event"] == name and all(entry.get(key) == value for key, value in wanted.items()):
                entry = change(dict(entry))
            if entry is not None:
                result.append(entry)
        return result
    return edit


def test_data_before_the_handshake():
    run = make_run([frame(0, "client", "SYN", attempt=1),
                    frame(1, "client", "DATA", b"x", seq=0, attempt=1),
                    frame(2, "server", "SYN/ACK", max_msg_size=20, rwnd=64)])
    check = result(run, "Handshake")
    assert check.status == FAIL and frames(check) == [2]


def test_a_missing_handshake_ack():
    check = result(real_run("5_small_window", without_frame(3)), "Handshake")
    assert check.status == FAIL and frames(check) == [4]


def test_a_capture_that_starts_in_the_middle():
    messages = lambda all_messages: {number: message for number, message in all_messages.items()
                                     if number > 3}
    assert result(real_run("5_small_window", messages), "Handshake").status == WARNING


def test_a_sequence_number_that_was_skipped():
    """M1 comes again in frame 8. Without it M1 never appears, and FIN (frame 12) shows that it should."""
    check = result(real_run("5_small_window", without_frame(8)), "Sequence numbers")
    assert check.status == FAIL and frames(check) == [12]
    assert "M1" in check.evidence[0]["what"]


def test_new_segments_out_of_order():
    run = make_run([frame(time, "client", "DATA", b"x", seq=seq, attempt=1)
                    for time, seq in enumerate((0, 2, 1))])
    check = result(run, "Sequence numbers")
    assert check.status == FAIL and frames(check) == [3]


def test_the_same_number_with_other_bytes():
    run = make_run([frame(0, "client", "DATA", b"x", seq=0, attempt=1),
                    frame(1, "client", "DATA", b"y", seq=0, attempt=2)])
    check = result(run, "Sequence numbers")
    assert check.status == FAIL and frames(check) == [2]


def test_an_ack_for_something_that_did_not_arrive():
    """Frame 7 answers M2 while M1 is missing, so ACK 2 there is a lie."""
    check = result(real_run("5_small_window", change_message(7, ack=2)), "ACK numbers")
    assert check.status == FAIL and frames(check) == [7]
    assert "ACK 2" in check.evidence[0]["what"] and "0" in check.evidence[0]["what"]


def test_data_that_was_not_acknowledged():
    second_ack = find_frame("1_no_loss", "ACK", 2)             # number 0 belongs to the handshake
    check = result(real_run("1_no_loss", without_frame(second_ack)), "ACK numbers")
    assert check.status == WARNING


def test_more_messages_in_flight_than_the_window():
    """The user chose a window of 8, but the log says 2: the same traffic is now too much."""
    smaller = change_events("START", lambda entry: {**entry, "window_size": 2})
    check = result(real_run("2_controlled_loss", change_client_log=smaller), "Window")
    assert check.status == FAIL
    assert "3 in flight" in check.evidence[0]["what"] and check.evidence[0]["frame"] is not None


def test_ignoring_the_congestion_window():
    too_small = change_events("WINDOW", lambda entry: {**entry, "new": 1.0})
    assert result(real_run("1_no_loss", change_client_log=too_small), "Window").status == FAIL


def test_a_message_above_the_maximum_size():
    smaller = change_events("CONNECTED", lambda entry: {**entry, "max_msg_size": 19})
    check = result(real_run("5_small_window", change_client_log=smaller), "Message size")
    assert check.status == FAIL and frames(check)[0] == 4
    check = result(real_run("5_small_window", change_message(2, max_msg_size=19)), "Message size")
    assert check.status == FAIL and frames(check)[0] == 4


def test_a_timeout_without_a_retransmission():
    not_sent = change_events("SEND", lambda entry: None, reason="timeout")
    check = result(real_run("5_small_window", change_client_log=not_sent), "Timeout → retransmission")
    assert check.status == FAIL
    assert "M1" in check.evidence[0]["what"]


def test_a_retransmission_that_did_not_reach_the_network():
    check = result(real_run("5_small_window", without_frame(8)), "Timeout → retransmission")
    assert check.status == FAIL


def test_a_timer_that_ran_out_too_early():
    early = change_events("TIMEOUT", lambda entry: {**entry, "timeout_s": 5.0})
    check = result(real_run("5_small_window", change_client_log=early), "Timeout → retransmission")
    assert check.status == WARNING and "timer" in check.explanation


def test_a_change_of_the_window_that_is_not_in_the_log():
    seen = []

    def remove_the_fifth(entry):
        """Removes the fifth event that it gets, and keeps the others."""
        seen.append(entry)
        return None if len(seen) == 5 else entry
    check = result(real_run("2_controlled_loss",
                            change_client_log=change_events("WINDOW", remove_the_fifth)),
                   "Congestion window")
    assert check.status == FAIL


@pytest.mark.parametrize("name, words, not_words", [
    ("9_broken_timeout", "did not change", "cut"),            # window_size 2 is the start window
    ("1_no_loss", "growth", "cut"),
    ("5_small_window", "1 cut to 1 after a timeout", "0 cuts")])
def test_the_congestion_window_in_words(name, words, not_words):
    """Only what happened is mentioned, so nobody has to read about 0 cuts."""
    explanation = result(real_run(name), "Congestion window").explanation
    assert words in explanation and not_words not in explanation


@pytest.mark.parametrize("name, cause", [("3_cubic", "loss"), ("3_cubic", "timeout"),
                                         ("4_compound", "loss"), ("4_compound", "timeout")])
def test_a_loss_that_does_not_shrink_the_window_enough(name, cause):
    too_large = change_events("WINDOW", lambda entry: {**entry, "new": entry["new"] + 1}, cause=cause)
    check = result(real_run(name, change_client_log=too_large), "Congestion window")
    assert check.status == FAIL and cause in check.evidence[0]["what"]


def test_a_dropped_message_that_is_in_the_capture():
    """The log says that M1 was dropped, but let the capture show its first copy."""
    messages = change_message(8, attempt=1)
    check = result(real_run("5_small_window", messages), "Log and capture")
    assert check.status == FAIL and 8 in frames(check)


def test_a_message_that_only_one_source_knows():
    second_data = find_frame("1_no_loss", "DATA", 1)
    check = result(real_run("1_no_loss", without_frame(second_data)), "Log and capture")
    assert check.status == FAIL
    unknown = change_events("WIRE", lambda entry: None, seq=1)
    check = result(real_run("1_no_loss", change_client_log=unknown), "Log and capture")
    assert check.status == FAIL and check.evidence[0]["frame"] is not None


def test_changed_content():
    check = result(real_run("5_small_window", change_message(8, payload=b"x" * 20)), "Content")
    assert check.status == FAIL


def test_a_server_that_reports_a_problem():
    check = result(real_run("5_small_window", change_message(13, ok=False)), "Content")
    assert check.status == FAIL and frames(check) == [13]


# ---------------------------------------------------------------------------
# Less information
# ---------------------------------------------------------------------------
def test_without_logs_the_capture_is_still_checked():
    nothing = lambda log: []
    run = real_run("2_controlled_loss", change_client_log=nothing, change_server_log=nothing)
    statuses = {check.name: check.status for check in checks.run_checks(run)}
    assert statuses["Sequence numbers"] == statuses["ACK numbers"] == statuses["Content"] == PASS
    for name in ("Window", "Timeout → retransmission", "Congestion window", "Log and capture"):
        assert statuses[name] == WARNING


def test_a_capture_that_ends_in_the_middle():
    first_half = lambda messages: {number: message for number, message in messages.items() if number < 10}
    statuses = {check.name: check.status
                for check in checks.run_checks(real_run("1_no_loss", first_half))}
    assert statuses["Content"] == statuses["Sequence numbers"] == WARNING


def test_an_unnecessary_retransmission():
    """Only the ACK was lost, so the server already had the segment."""
    run = make_run([
        frame(0.0, "client", "SYN", attempt=1),
        frame(0.0, "server", "SYN/ACK", max_msg_size=20, rwnd=64),
        frame(0.0, "client", "ACK", ack=-1),
        frame(0.05, "client", "DATA", b"x", seq=0, attempt=1),
        frame(1.10, "client", "DATA", b"x", seq=0, attempt=2),
        frame(1.10, "server", "ACK", ack=0),
    ], client_log=[
        event(0.00, "START", window_size=4, cc="cubic"),
        event(0.00, "CONNECTED", max_msg_size=20, rwnd=64),
        event(0.00, "WINDOW", old=2.0, new=2.0, cause="start"),
        event(0.00, "SEND", type="DATA", seq=0, attempt=1, len=1, reason="new"),
        event(0.05, "WIRE", type="DATA", seq=0, attempt=1),
        event(1.00, "TIMEOUT", type="DATA", seq=0, timeout_s=1.0),
        event(1.00, "WINDOW", old=2.0, new=1.0, cause="timeout", seq=0),
        event(1.00, "SEND", type="DATA", seq=0, attempt=2, len=1, reason="timeout"),
        event(1.10, "WIRE", type="DATA", seq=0, attempt=2),
    ])
    check = result(run, "Timeout → retransmission")
    assert check.status == WARNING and "not necessary" in check.explanation


def test_a_client_that_gave_up():
    run = make_run([frame(0, "client", "SYN", attempt=1), frame(3, "client", "SYN", attempt=2)],
                   client_log=[event(0, "START", window_size=4, cc="cubic"),
                               event(0, "SEND", type="SYN", attempt=1),
                               event(3, "TIMEOUT", type="SYN", timeout_s=3.0),
                               event(3, "SEND", type="SYN", attempt=2),
                               event(6, "TIMEOUT", type="SYN", timeout_s=3.0),
                               event(6, "ERROR", reason="the server does not answer")])
    check = result(run, "Timeout → retransmission")
    assert check.status == WARNING and "1 timeout" in check.explanation
    assert check.evidence[0]["what"] == "the server does not answer"
    assert result(run, "Handshake").status == WARNING


def test_an_empty_message():
    empty = hashlib.sha256(b"").hexdigest()
    run = make_run([frame(0, "client", "SYN", attempt=1),
                    frame(0, "server", "SYN/ACK", max_msg_size=20, rwnd=64),
                    frame(0, "client", "ACK", ack=-1),
                    frame(0, "client", "FIN", attempt=1, segments=0, bytes=0, sha256=empty),
                    frame(0, "server", "FIN/ACK", ok=True, bytes=0, sha256=empty)])
    for name in ("Handshake", "Sequence numbers", "ACK numbers", "Message size", "Content"):
        assert result(run, name).status == PASS, name


def test_the_worst_status_wins():
    second_data = find_frame("1_no_loss", "DATA", 1)
    good, bad = real_run("1_no_loss"), real_run("1_no_loss", without_frame(second_data))
    assert checks.overall(checks.run_checks(good)) == PASS
    assert checks.overall(checks.run_checks(bad)) == FAIL
