# tests/test_transport.py
"""
Tests for transport.py: rebuilding the message process of the reliable UDP protocol from
a capture, and connecting it to the logs.
"""

import pandas as pd
import pytest

from helpers import CONN, START, capture_path, event, frame, make_run, real_run
import transport
from messages import decode, encode
from pcap_analyzer import analyze_pcap


def marks(run):
    """{frame: marks} of the messages that have a mark."""
    return {row.frame: row.marks for row in run.messages.itertuples() if row.marks}


HANDSHAKE = [
    frame(0.000, "client", "SYN", attempt=1),
    frame(0.001, "server", "SYN/ACK", attempt=1, max_msg_size=20, rwnd=64),
    frame(0.002, "client", "ACK", ack=-1),
]


# ---------------------------------------------------------------------------
# One row per message
# ---------------------------------------------------------------------------
def test_every_message_becomes_a_row():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"hello", seq=0, attempt=1),
        frame(0.06, "server", "ACK", ack=0, max_msg_size=10),
        frame(0.10, "client", "DATA", b"wor", seq=1, attempt=2, part=1, parts=2),
    ])
    assert (run.conn, run.client, run.server) == (CONN, "127.0.0.1:50000", "127.0.0.1:5560")
    rows = run.messages
    assert list(rows["frame"]) == [1, 2, 3, 4, 5, 6]
    assert list(rows["type"]) == ["SYN", "SYN/ACK", "ACK", "DATA", "ACK", "DATA"]
    assert list(rows["sender"]) == ["client", "server", "client", "client", "server", "client"]
    assert rows["time"].iloc[3] == pytest.approx(0.05)
    assert (rows["seq"].iloc[3], rows["size"].iloc[3], rows["attempt"].iloc[3]) == (0, 5, 1)
    assert (rows["ack"].iloc[4], rows["max_msg_size"].iloc[4]) == (0, 10)
    assert (rows["max_msg_size"].iloc[1], rows["rwnd"].iloc[1]) == (20, 64)
    assert rows["part"].iloc[5] == "1/2"
    assert rows["details"].iloc[1] == ""                       # everything has its own column


def test_several_connections_in_one_capture():
    """Two clients that chose the same connection number are still two runs."""
    syn = decode(encode("SYN", CONN, attempt=1))
    ack = decode(encode("SYN/ACK", CONN, max_msg_size=20, rwnd=64))
    packets = pd.DataFrame(
        [(1, START, "127.0.0.1", 50000, "127.0.0.1", 5560, 77),
         (2, START + 1, "127.0.0.1", 50001, "127.0.0.1", 5560, 77),
         (3, START + 2, "127.0.0.1", 5560, "127.0.0.1", 50001, 77)],
        columns=["frame", "time", "src", "sport", "dst", "dport", "length"])
    first, second = transport.find_runs(packets, {1: syn, 2: syn, 3: ack}, [], [])
    assert (first.client, list(first.messages["frame"])) == ("127.0.0.1:50000", [1])
    assert (second.client, list(second.messages["frame"])) == ("127.0.0.1:50001", [2, 3])
    assert list(second.messages["time"]) == [0.0, 1.0]


# ---------------------------------------------------------------------------
# The marks
# ---------------------------------------------------------------------------
def test_gap_duplicate_ack_and_retransmission():
    """The example of M0, M2, M3, and then M1 again."""
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"0", seq=0, attempt=1),           # 4
        frame(0.05, "server", "ACK", ack=0),
        frame(0.10, "client", "DATA", b"2", seq=2, attempt=1),           # 6: M1 is missing
        frame(0.10, "server", "ACK", ack=0),                             # 7
        frame(0.11, "client", "DATA", b"3", seq=3, attempt=1),           # 8: still missing
        frame(0.11, "server", "ACK", ack=0),                             # 9
        frame(1.05, "client", "DATA", b"1", seq=1, attempt=2),           # 10
        frame(1.05, "server", "ACK", ack=3),
    ])
    assert marks(run) == {6: "gap: M1 is missing", 7: "duplicate ACK", 8: "gap: M1 is missing",
                          9: "duplicate ACK", 10: "retransmission"}


def test_a_copy_that_was_not_needed_is_also_a_duplicate_message():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"0", seq=0, attempt=1),
        frame(0.05, "server", "ACK", ack=0),
        frame(0.10, "client", "DATA", b"0", seq=0, attempt=2),
        frame(0.10, "server", "ACK", ack=0),
    ])
    assert marks(run) == {6: "retransmission, duplicate message", 7: "duplicate ACK"}


def test_old_ack():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"0", seq=0, attempt=1),
        frame(0.05, "client", "DATA", b"1", seq=1, attempt=1),
        frame(0.06, "server", "ACK", ack=1),
        frame(0.07, "server", "ACK", ack=0),
    ])
    assert marks(run) == {7: "old ACK"}


def test_several_missing_segments_are_named():
    run = make_run(HANDSHAKE + [frame(0.05, "client", "DATA", b"x", seq=seq, attempt=1)
                                for seq in (1, 7)])
    assert marks(run) == {4: "gap: M0 is missing", 5: "gap: M0, M2, M3 and 3 more are missing"}


def test_parts_of_one_segment_are_not_duplicates():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"ab", seq=0, attempt=2, part=1, parts=2),
        frame(0.05, "server", "ACK", ack=-1),
        frame(0.05, "client", "DATA", b"cd", seq=0, attempt=2, part=2, parts=2),
        frame(0.05, "server", "ACK", ack=0),
    ])
    assert marks(run) == {4: "retransmission", 5: "duplicate ACK", 6: "retransmission"}


def test_parts_of_different_attempts_do_not_complete_a_segment():
    """Part 1 of attempt 2 and part 2 of attempt 3 may be cut in different places."""
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"abc", seq=0, attempt=2, part=1, parts=2),
        frame(0.05, "server", "ACK", ack=-1),
        frame(0.06, "client", "DATA", b"cd", seq=0, attempt=3, part=2, parts=2),
        frame(0.06, "server", "ACK", ack=-1),
        frame(0.07, "client", "DATA", b"x", seq=1, attempt=1),
    ])
    assert marks(run)[8] == "gap: M0 is missing"


def test_messages_that_the_server_does_not_accept():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"x" * 21, seq=0, attempt=1),
        frame(0.05, "client", "DATA", b"x", seq=64, attempt=1),
        frame(0.05, "client", "DATA", b"x", seq=0, attempt=2),
    ])
    assert marks(run) == {4: "refused: larger than the server allows",
                          5: "refused: outside the window of the server", 6: "retransmission"}


def test_a_capture_that_starts_in_the_middle_is_not_full_of_gaps():
    """Without the beginning, the first segment we see is the starting point."""
    run = make_run([
        frame(0.00, "client", "DATA", b"x", seq=500, attempt=1),
        frame(0.00, "server", "ACK", ack=500),
        frame(0.01, "client", "DATA", b"x", seq=502, attempt=1),
    ])
    assert marks(run) == {3: "gap: M501 is missing"}


def test_the_message_is_rebuilt_from_the_capture():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"cd", seq=1, attempt=1, part=2, parts=2),
        frame(0.05, "client", "DATA", b"e", seq=2, attempt=1),
        frame(0.05, "client", "DATA", b"ab", seq=1, attempt=1, part=1, parts=2),
        frame(0.05, "client", "DATA", b"0", seq=0, attempt=2),
    ])
    assert transport.server_state(run).content() == b"0abcde"


def test_a_control_message_that_was_sent_again():
    run = make_run([frame(1.0, "client", "SYN", attempt=2)])
    assert marks(run) == {1: "sent again"}


# ---------------------------------------------------------------------------
# The logs
# ---------------------------------------------------------------------------
def test_events_that_have_no_frame_are_added_from_the_log():
    run = make_run(HANDSHAKE + [
        frame(0.05, "client", "DATA", b"0", seq=0, attempt=1),
        frame(1.10, "client", "DATA", b"1", seq=1, attempt=2),
    ], client_log=[
        event(0.003, "SEND", type="DATA", seq=0, attempt=1, len=1),
        event(0.004, "DROPPED", type="DATA", seq=1, attempt=1, cause="controlled loss"),
        event(0.049, "WIRE", type="DATA", seq=0, attempt=1, waited_ms=46.0),
        event(1.050, "TIMEOUT", type="DATA", seq=1, timeout_s=1.0),
        event(1.099, "WIRE", type="DATA", seq=1, attempt=2, waited_ms=49.0),
    ])
    timeline = transport.timeline(run)
    assert list(timeline["type"]) == ["SYN", "SYN/ACK", "ACK", "DROPPED", "DATA", "TIMEOUT", "DATA"]
    assert list(timeline["source"]) == ["capture"] * 3 + ["log", "capture", "log", "capture"]
    dropped, first_data = timeline.iloc[3], timeline.iloc[4]
    assert (dropped["seq"], dropped["marks"]) == (1, "controlled loss, never reached the network")
    assert dropped["time"] == dropped["sent"] == pytest.approx(0.004)
    # M0 was sent at 0.003 and waited in the emulated network until it was captured
    assert (first_data["sent"], first_data["time"]) == pytest.approx((0.003, 0.05))
    assert (timeline["sent"].iloc[:3] == timeline["time"].iloc[:3]).all()
    assert transport.frame_of(run, seq=1, attempt=2) == 5
    assert transport.frame_of(run, seq=1, attempt=1) is None


def test_the_clocks_of_the_log_and_the_capture_are_compared():
    run = make_run(HANDSHAKE + [frame(0.05 + 0.001 * seq, "client", "DATA", b"x", seq=seq, attempt=1)
                                for seq in range(5)],
                   client_log=[event(0.0495 + 0.001 * seq, "WIRE", type="DATA", seq=seq, attempt=1)
                               for seq in range(5)])
    assert transport.clock_difference_ms(run) == pytest.approx(0.5)
    assert transport.clock_difference_ms(make_run(HANDSHAKE)) is None


def test_only_the_events_of_this_connection_are_used():
    run = make_run(HANDSHAKE, server_log=[
        {"time": START, "event": "START"}, event(0, "CONNECTED"),
        {"time": START, "event": "CONNECTED", "conn": CONN + 1}])
    assert [entry["event"] for entry in run.server_log] == ["CONNECTED"]


def test_reading_a_log_skips_a_line_that_was_cut():
    text = '{"time": 1.5, "event": "START"}\n\n{"time": 2.5, "event": "TIMEOUT", "seq": 1}\n{"time": 3.'
    assert transport.read_log(text) == [{"time": 1.5, "event": "START"},
                                        {"time": 2.5, "event": "TIMEOUT", "seq": 1}]


# ---------------------------------------------------------------------------
# Real captures
# ---------------------------------------------------------------------------
def test_the_small_window_scenario():
    """Checked by hand in Wireshark: 13 frames, and frame 8 is M1 again."""
    run = real_run("5_small_window")
    assert len(run.messages) == 13
    assert marks(run) == {6: "gap: M1 is missing", 7: "duplicate ACK", 8: "retransmission"}
    assert [row.type for row in transport.timeline(run).itertuples() if row.source == "log"] == [
        "DROPPED", "TIMEOUT"]
    assert abs(transport.clock_difference_ms(run)) < 5


def test_the_packet_table_names_the_messages():
    analysis = analyze_pcap(capture_path("5_small_window.pcapng"))
    assert set(analysis.packets["protocol"]) == {"RUDP"}
    assert analysis.packets["info"].iloc[7] == "DATA M1 attempt 2, 20 bytes"
    assert analysis.packets["info"].iloc[8] == "ACK 2"


def test_ordinary_captures_have_no_runs():
    analysis = analyze_pcap(capture_path("scenario1_server_only.pcapng"))
    assert analysis.udp_messages == {}
    assert transport.find_runs(analysis.packets, analysis.udp_messages, [], []) == []


# ---------------------------------------------------------------------------
# The numbers of a run
# ---------------------------------------------------------------------------
SMALL_LOG = [
    event(0.0, "START", bytes=40, window_size=4, timeout=1.0, cc="cubic", loss_prob=0.0,
          delay_ms=50.0, seed=1, drop="DATA 1"),
    event(0.0, "CONNECTED", max_msg_size=20, rwnd=64),
    event(0.0, "WINDOW", old=2.0, new=2.0, cause="start", cwnd=2.0),
    event(0.0, "SEND", type="DATA", seq=0, attempt=1, len=20, reason="new"),
    event(0.1, "RECEIVED", type="ACK", ack=0, status="new", rtt_ms=100.0),
    event(0.1, "WINDOW", old=2.0, new=3.0, cause="slow start", ack=0, cwnd=3.0),
    event(1.0, "TIMEOUT", type="DATA", seq=1, timeout_s=1.0),
    event(1.0, "WINDOW", old=3.0, new=1.0, cause="timeout", seq=1, cwnd=1.0),
    event(1.0, "SEND", type="DATA", seq=1, attempt=2, len=20, reason="timeout"),
    event(1.2, "RECEIVED", type="ACK", ack=1, status="new", rtt_ms=None),
    event(1.3, "SEND", type="FIN", attempt=1),
    event(1.3, "END", bytes=40, segments=2, seconds=1.2, throughput_kbps=0.3, retransmissions=1,
          timeouts=1, dropped=1, ok=True),
]
SMALL_CAPTURE = HANDSHAKE + [
    frame(0.05, "client", "DATA", b"x" * 20, seq=0, attempt=1),
    frame(0.10, "server", "ACK", ack=0),
    frame(1.05, "client", "DATA", b"x" * 20, seq=1, attempt=2),
    frame(1.20, "server", "ACK", ack=1),
]


def test_the_numbers_of_a_run_come_from_both_sources():
    numbers = transport.summary(make_run(SMALL_CAPTURE, client_log=SMALL_LOG))
    assert numbers["seconds"] == 1.2 and numbers["timeouts"] == 1 and numbers["dropped"] == 1
    assert numbers["capture_seconds"] == pytest.approx(1.15)             # first DATA to last ACK
    assert numbers["capture_kbps"] == pytest.approx(40 * 8 / 1000 / 1.15)
    assert numbers["capture_retransmissions"] == 1
    assert numbers["largest_window"] == 3.0
    # 2 for 0.1 s, 3 for 0.9 s, 1 for 0.2 s (until the last ACK)
    assert numbers["average_window"] == pytest.approx((2 * 0.1 + 3 * 0.9 + 1 * 0.2) / 1.2)
    assert (numbers["min_rtt_ms"], numbers["median_rtt_ms"]) == (100.0, 100.0)


def test_the_time_that_is_lost_when_the_window_is_small():
    numbers = transport.summary(make_run(SMALL_CAPTURE, client_log=SMALL_LOG))
    assert numbers["waiting_seconds"] == 1.0                             # one timer of 1 second
    assert numbers["loss_cuts"] == 0
    assert numbers["small_window_share"] == 1.0                          # always below 4 packets
    cubic, compound = transport.summary(real_run("3_cubic")), transport.summary(real_run("4_compound"))
    assert cubic["waiting_seconds"] == cubic["timeouts"] * 1.0
    assert cubic["small_window_share"] > compound["small_window_share"]


def test_which_transmissions_were_lost():
    """The position among all the DATA messages that the client sent, from 1."""
    log = [
        event(0.00, "DROPPED", type="SYN", attempt=1, cause="controlled loss"),       # not DATA
        event(0.01, "SEND", type="DATA", seq=0, attempt=1),
        event(0.01, "SEND", type="DATA", seq=1, attempt=1),
        event(0.01, "DROPPED", type="DATA", seq=1, attempt=1, cause="random loss"),
        event(1.01, "SEND", type="DATA", seq=1, attempt=2),
        event(1.02, "SEND", type="DATA", seq=2, attempt=1),
        event(1.02, "DROPPED", type="DATA", seq=2, attempt=1, cause="random loss"),
    ]
    assert transport.lost_transmissions(make_run(SMALL_CAPTURE, client_log=log)) == [2, 4]
    assert transport.lost_transmissions(make_run(SMALL_CAPTURE)) == []


def test_the_two_real_runs_lost_the_same_transmissions():
    """Same loss_prob and seed, so the two algorithms met the same network."""
    cubic, compound = (transport.lost_transmissions(real_run(name)) for name in ("3_cubic", "4_compound"))
    assert len(cubic) > 10 and cubic == compound


def test_without_a_log_only_the_capture_gives_numbers():
    numbers = transport.summary(make_run(SMALL_CAPTURE))
    assert numbers["capture_seconds"] == pytest.approx(1.15)
    assert numbers["seconds"] is numbers["timeouts"] is numbers["average_window"] is None


def test_a_run_without_data_has_no_time():
    assert transport.summary(make_run(HANDSHAKE))["capture_seconds"] is None


def test_the_window_over_time():
    table = transport.window_changes(make_run(SMALL_CAPTURE, client_log=SMALL_LOG))
    assert list(table["time"]) == pytest.approx([0.0, 0.1, 1.0])
    assert list(table["new"]) == [2.0, 3.0, 1.0]
    assert list(table["cause"]) == ["start", "slow start", "timeout"]
    assert transport.window_changes(make_run(SMALL_CAPTURE)).empty


def test_the_conditions_of_a_run():
    conditions = transport.conditions(make_run(SMALL_CAPTURE, client_log=SMALL_LOG))
    assert conditions == {"bytes": 40, "maximum_msg_size": 20, "window_size": 4, "timeout": 1.0,
                          "loss_prob": 0.0, "delay_ms": 50.0, "seed": 1, "drop": "DATA 1"}
    assert transport.algorithm(make_run(SMALL_CAPTURE, client_log=SMALL_LOG)) == "CUBIC"
    assert transport.algorithm(make_run(SMALL_CAPTURE)) == "unknown algorithm"


def test_the_acknowledged_data_over_time():
    table = transport.progress(make_run(SMALL_CAPTURE))
    assert list(table["time"]) == pytest.approx([0.0, 0.05, 1.15])     # from the first DATA
    assert list(table["bytes"]) == [0, 20, 40]


def test_the_parts_of_a_segment_are_one_retransmission():
    numbers = transport.summary(real_run("6_dynamic_size"))
    assert numbers["capture_retransmissions"] == numbers["retransmissions"] == 2


def test_the_two_real_runs_agree_with_the_log():
    for name in ("3_cubic", "4_compound"):
        numbers = transport.summary(real_run(name))
        assert numbers["capture_retransmissions"] <= numbers["retransmissions"]
        assert numbers["capture_seconds"] == pytest.approx(numbers["seconds"], abs=0.1)
        assert numbers["largest_window"] == 64


def test_which_log_is_which():
    client, server = [event(0, "START", cc="cubic")], [{"time": 0, "event": "START", "listening_on": "x"}]
    assert transport.sort_logs([server, client]) == (client, server)
    assert transport.sort_logs([client]) == (client, [])
    assert transport.sort_logs([]) == ([], [])
