# tests/test_app.py
"""
Tests for the pages: the real app runs without a browser (streamlit.testing), and the
tests read what it shows.
"""

import pytest
from streamlit.testing.v1 import AppTest

from helpers import ROOT, capture_path, real_run
import ai_assistant
import transport


def open_app(page, capture="5_small_window.pcapng"):
    """Run the app with one tab open and one capture chosen."""
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60)
    app.session_state["page"] = page
    app.session_state["capture"] = capture_path(capture)
    app.run()
    assert not app.exception, app.exception[0].stack_trace
    return app


def shown(app):
    """Everything that is written on the page, as one text."""
    elements = [*app.title, *app.subheader, *app.markdown, *app.caption, *app.info, *app.warning, *app.error]
    return "\n".join(str(element.value) for element in elements)


def metrics(app):
    """{label: value} of the metrics on the page."""
    return {metric.label: metric.value for metric in app.metric}


@pytest.mark.parametrize("page", ["overview", "packets", "http", "tcp", "flows", "transport", "compare", "ai",
                                  "exposure"])
@pytest.mark.parametrize("capture", ["5_small_window.pcapng", "scenario2_server_proxy.pcapng"])
def test_every_tab_works(page, capture):
    assert capture in shown(open_app(page, capture))


# ---------------------------------------------------------------------------
# The Transport tab
# ---------------------------------------------------------------------------
def test_the_numbers_of_the_run():
    app = open_app("transport")
    numbers = metrics(app)
    assert numbers["DATA messages"] == "4"                                # in the header
    assert numbers["Retransmissions"] == numbers["Timeouts"] == "1"
    assert "CUBIC" in shown(app) and "DATA 1" in shown(app)               # the conditions


def test_every_check_is_on_the_page():
    text = shown(open_app("transport"))
    assert text.count("-badge[") >= 9 and "FAIL" not in text
    for name in ("Handshake", "Sequence numbers", "ACK numbers", "Window", "Message size",
                 "Timeout → retransmission", "Congestion window", "Log and capture", "Content"):
        assert f"**{name}**" in text


def test_a_warning_shows_its_evidence_at_once():
    app = open_app("transport", "7_lost_handshake.pcapng")
    assert "WARNING" in shown(app)
    evidence = [table.value for table in app.dataframe if "what" in table.value]
    assert "SYN" in " ".join(evidence[0]["what"])


def test_a_failed_check_shows_the_frames_that_broke_the_rule():
    app = open_app("transport", "8_broken_window.pcapng")
    assert "FAIL" in shown(app) and "8 of 9 passed" in shown(app)
    evidence = next(table.value for table in app.dataframe if "what" in table.value
                    and "the limit is" in " ".join(table.value["what"]))
    assert evidence["frame"].notna().all()


def test_the_table_of_messages():
    app = open_app("transport")
    table = app.dataframe[-1].value
    assert list(table["frame"].dropna()) == list(range(1, 14))
    assert "DROPPED" in list(table["type"])                               # only the log knows it
    app.toggle(key="only_marked").set_value(True).run()
    marked = app.dataframe[-1].value
    assert 0 < len(marked) < len(table) and all(marked["marks"])
    app.multiselect(key="message_types").set_value(["DATA"]).run()
    assert set(app.dataframe[-1].value["type"]) == {"DATA"}


def test_a_long_run_can_be_read_from_every_event():
    app = open_app("transport", "2_controlled_loss.pcapng")
    places = app.selectbox(key="ladder_start")
    assert places.options[0] == "the beginning"
    assert any("M5 dropped" in place for place in places.options)
    assert "the timer of M12 ran out" in places.options[-1]
    rows = transport.timeline(real_run("2_controlled_loss"))
    places.set_value(int(rows.index[rows["source"] == "log"][-1])).run()
    assert not app.exception
    assert app.selectbox(key="ladder_start").index == len(places.options) - 1


def test_the_ai_can_be_asked_about_a_run(monkeypatch):
    seen = {}

    def fake_model(question, context, *_):
        """Instead of Gemini: remembers what it was given, and cites the retransmission of M5."""
        seen.update(context, question=question)
        return ai_assistant.AiAnswer("M5 was dropped.", [{"frame": 26, "timestamp_s": None,
                                                          "description": "M5 again"}], "high")
    monkeypatch.setattr(ai_assistant, "ask_gemini", fake_model)
    monkeypatch.setattr(ai_assistant, "get_api_key", lambda: "not a real key")

    app = open_app("ai", "2_controlled_loss.pcapng")
    assert "Transport tab" in shown(app)                                  # what the model knows
    app.chat_input[0].set_value("Why was M5 sent again?").run()
    assert not app.exception
    assert seen["question"] == "Why was M5 sent again?" and seen["reliable_udp_runs"]
    assert "M5 was dropped." in shown(app)


def test_a_capture_without_our_protocol():
    assert "No messages of the reliable UDP protocol" in shown(open_app("transport", "scenario1_server_only.pcapng"))


# ---------------------------------------------------------------------------
# The Compare tab
# ---------------------------------------------------------------------------
def test_cubic_and_compound_are_compared_first():
    app = open_app("compare")
    text = shown(app)
    assert "SAME CONDITIONS" in text and "same 21 transmissions" in text
    table = app.dataframe[0].value
    assert list(table.columns) == ["", "CUBIC", "Compound TCP"]
    assert "Total time" in list(table[""]) and "Timeouts" in list(table[""])


def test_runs_with_different_conditions():
    app = open_app("compare")
    app.selectbox(key="first_run").select_index(0).run()                  # 1_no_loss
    text = shown(app)
    assert "DIFFERENT CONDITIONS" in text and "window_size" in text
    assert not app.exception


def test_a_run_is_not_compared_with_itself():
    app = open_app("compare")
    app.selectbox(key="second_run").select_index(app.selectbox(key="first_run").index).run()
    assert "Choose two different runs" in shown(app)
