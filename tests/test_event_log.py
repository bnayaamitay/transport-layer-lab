# tests/test_event_log.py
"""Tests for event_log.py: the log file and the lines on the screen."""
import json
import threading
import time

import pytest

from event_log import EventLog, describe


def read(path):
    """The events of a log file."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_every_event_is_one_json_line_with_its_time(tmp_path):
    path = tmp_path / "new folder" / "client.jsonl"
    before = time.time()
    with EventLog("client", path, quiet=True) as log:
        log("SEND", type="DATA", seq=3, attempt=1)
        log("TIMEOUT", seq=3)
    first, second = read(path)
    assert (first["event"], first["seq"], first["attempt"]) == ("SEND", 3, 1)
    assert before <= first["time"] <= second["time"] <= time.time()


def test_hebrew_stays_readable_in_the_file(tmp_path):
    path = tmp_path / "server.jsonl"
    with EventLog("server", path, quiet=True) as log:
        log("END", text="שלום")
    assert "שלום" in path.read_text(encoding="utf-8")


def test_two_threads_do_not_mix_their_lines(tmp_path):
    path = tmp_path / "client.jsonl"
    with EventLog("client", path, quiet=True) as log:
        threads = [threading.Thread(target=lambda: [log("WIRE", seq=seq) for seq in range(300)])
                   for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    events = read(path)
    assert len(events) == 1200
    assert [event["time"] for event in events] == sorted(event["time"] for event in events)


def test_quiet_prints_only_the_beginning_and_the_end(capsys):
    log = EventLog("client", quiet=True)
    log("START", to="127.0.0.1:5560", bytes=80)
    log("TIMEOUT", seq=1)
    log("SEND", type="SYN", attempt=1)
    printed = capsys.readouterr().out
    assert "[client]" in printed and "80" in printed
    assert "TIMEOUT" not in printed and "SYN" not in printed


def test_without_quiet_every_line_has_a_time_and_a_name(capsys):
    log = EventLog("server")
    log("TIMEOUT", type="SYN/ACK")
    line = capsys.readouterr().out
    assert line.startswith("[server] ") and "SYN/ACK" in line
    time.strptime(line.split()[1].split(".")[0], "%H:%M:%S")


def test_a_server_shows_which_connection_every_line_belongs_to(capsys):
    log = EventLog("server", show_conn=True)
    log("SEND", type="ACK", conn=48213, ack=3)
    log("CONNECTED", conn=48213, client="127.0.0.1:50000")
    ack, connected = capsys.readouterr().out.splitlines()
    assert ack.endswith("  #48213  -> ACK 3")
    assert connected.endswith("  #48213  CONNECTED  client=127.0.0.1:50000")


def test_events_that_are_only_for_the_file_print_nothing(capsys):
    EventLog("client")("WIRE", type="DATA", seq=1, attempt=1, waited_ms=50.2)
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("event, fields, expected", [
    ("SEND", dict(type="DATA", seq=1, attempt=1, len=20, reason="new", window=4, in_flight=2),
     "-> M1  20 bytes  (2 in flight, window 4)"),
    ("SEND", dict(type="DATA", seq=1, attempt=2, len=20, reason="timeout", window=1, in_flight=2),
     "-> M1  20 bytes  attempt 2 (timeout)"),
    ("SEND", dict(type="DATA", seq=1, attempt=2, len=8, reason="timeout", window=1, in_flight=2,
                  part=2, parts=3), "-> M1 part 2/3  8 bytes  attempt 2 (timeout)"),
    ("SEND", dict(type="SYN", attempt=1), "-> SYN"),
    ("SEND", dict(type="SYN", attempt=2), "-> SYN  attempt 2"),
    ("SEND", dict(type="SYN/ACK", conn=7, attempt=1, max_msg_size=20, rwnd=64),
     "-> SYN/ACK  max_msg_size=20, rwnd=64"),
    ("SEND", dict(type="ACK", conn=7, ack=3), "-> ACK 3"),
    ("SEND", dict(type="ACK", conn=7, ack=3, max_msg_size=200), "-> ACK 3  max_msg_size=200"),
    ("SEND", dict(type="ACK", conn=7, ack=-1), "-> ACK -1"),
    ("DROPPED", dict(type="DATA", seq=1, attempt=1, cause="controlled loss"),
     "xx M1  DROPPED, controlled loss"),
    ("DROPPED", dict(type="SYN", attempt=1, cause="controlled loss"),
     "xx SYN  DROPPED, controlled loss"),
    ("RECEIVED", dict(type="ACK", ack=2, status="new", rtt_ms=51.27), "<- ACK 2  new, RTT 51.3 ms"),
    ("RECEIVED", dict(type="ACK", ack=2, status="new", rtt_ms=None), "<- ACK 2  new"),
    ("RECEIVED", dict(type="ACK", ack=2, status="duplicate", count=3), "<- ACK 2  duplicate (3)"),
    ("RECEIVED", dict(type="DATA", conn=7, seq=2, attempt=1, len=20, status="after a gap", ack=0),
     "<- M2  20 bytes  after a gap"),
    ("TIMEOUT", dict(seq=1), "!! TIMEOUT of M1"),
    ("LOSS", dict(seq=1, cause="3 duplicate ACKs"), "!! M1 is lost: 3 duplicate ACKs"),
    ("WINDOW", dict(old=2.0, new=3.0, cause="slow start", ack=0, cwnd=3.0),
     "   window 2.0 -> 3.0  (slow start)"),
    ("MAX_MSG_SIZE", dict(old=400, new=200, ack=5), "   max_msg_size 400 -> 200"),
    ("CONNECTED", dict(conn=7, max_msg_size=20), "CONNECTED  conn=7, max_msg_size=20"),
    ("END", dict(seconds=1.25, ok=True), "END\n    seconds  1.25\n    ok       True"),
])
def test_what_is_printed(event, fields, expected):
    assert describe(event, fields) == expected
