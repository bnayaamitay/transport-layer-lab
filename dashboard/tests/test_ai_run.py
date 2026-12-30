# tests/test_ai_run.py
"""
What the AI gets about a run of the reliable UDP protocol. The model itself is not
called: the tests look at the context that would be sent to it.
"""

import json

import pytest

from helpers import analyze_pcap, capture_path, transport
from ai_assistant import AiAnswer, build_context, verify_evidence


def analysis_of(name):
    """A recorded scenario with its logs, as the dashboard loads it."""
    path = capture_path(f"{name}.pcapng")
    analysis = analyze_pcap(path)
    analysis.runs = transport.find_runs(analysis.packets, analysis.udp_messages, *transport.logs_next_to(path))
    return analysis


def run_in_context(name):
    """The part of the context that describes the run."""
    return build_context(analysis_of(name))["reliable_udp_runs"][0]


def test_the_ai_gets_the_settings_and_the_numbers():
    run = run_in_context("2_controlled_loss")
    assert run["congestion_control"] == "CUBIC"
    assert run["settings"]["drop"] == "DATA 5, DATA 12"
    assert (run["numbers"]["retransmissions"], run["numbers"]["timeouts"]) == (2, 1)


def test_the_ai_gets_the_answers_of_the_checks():
    checks = {check["name"]: check for check in run_in_context("9_broken_timeout")["checks"]}
    assert len(checks) == 9 and checks["Handshake"]["status"] == "PASS"
    failed = checks["Timeout → retransmission"]
    assert failed["status"] == "FAIL"
    assert failed["evidence"][0]["what"] == "M1: timeout, but it was not sent again"


def test_the_ai_gets_what_was_unusual():
    events = run_in_context("2_controlled_loss")["events"]
    dropped = [event for event in events if event["type"] == "DROPPED"]
    assert [(event["segment"], event["frame"]) for event in dropped] == [("M5", None), ("M12", None)]
    again = [event for event in events if "retransmission" in event["what"]]
    assert [(event["segment"], event["frame"]) for event in again] == [("M5", 26), ("M12", 28)]
    assert any(event["what"] == "the timer of M12 ran out after 1 s" for event in events)


@pytest.mark.parametrize("name", ["2_controlled_loss", "3_cubic", "8_broken_window"])
def test_every_frame_that_the_ai_gets_passes_the_verification(name):
    analysis = analysis_of(name)
    run = build_context(analysis)["reliable_udp_runs"][0]
    rows = run["events"] + [row for check in run["checks"] for row in check["evidence"]]
    evidence = [{"frame": row["frame"], "timestamp_s": row["time_s"]} for row in rows
                if row["frame"] is not None]
    assert evidence
    result = verify_evidence(AiAnswer("", evidence), analysis)
    assert {row["status"] for row in result.verification} == {"✅ verified"}


@pytest.mark.parametrize("name", ["3_cubic", "4_compound"])
def test_a_long_run_is_short_in_the_context(name):
    context = build_context(analysis_of(name))
    events = context["reliable_udp_runs"][0]["events"]
    assert sum(event["type"] == "DROPPED" for event in events) == 21           # nothing important is cut
    assert not context["reliable_udp_runs"][0]["events_truncated"]
    assert len(json.dumps(context, ensure_ascii=False)) < 40_000               # about 10,000 tokens


def test_a_capture_without_our_protocol_has_no_runs():
    assert "reliable_udp_runs" not in build_context(analyze_pcap(capture_path("scenario2_server_proxy.pcapng")))
