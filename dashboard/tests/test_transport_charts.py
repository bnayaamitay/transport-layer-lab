# tests/test_transport_charts.py
"""Tests for transport_charts.py: do the charts show the numbers of the run?"""

import pytest

from helpers import real_run
import transport
import transport_charts as charts


def series(figure):
    """{name: trace} of the traces that have a name."""
    return {trace.name: trace for trace in figure.data if trace.name}


def no_log(_log):
    """A change for real_run(): there is no log at all."""
    return []


def texts(figure):
    """Every text that is written on the chart."""
    found = [annotation.text for annotation in figure.layout.annotations]
    for trace in figure.data:
        found += [text for text in (trace.text if trace.text is not None else []) if text]
    return found


# ---------------------------------------------------------------------------
# The ladder
# ---------------------------------------------------------------------------
def test_the_ladder_of_the_small_window_scenario():
    figure = charts.ladder(transport.timeline(real_run("5_small_window")))
    written = " | ".join(texts(figure))
    for text in ("SYN", "M1, attempt 2", "frame 8", "gap: M1 is missing", "ACK 0", "duplicate ACK",
                 "the timer of M1 ran out after 1 s", "client", "server"):
        assert text in written, text


def test_what_the_two_sides_agree_on_is_written_on_the_arrows():
    figure = charts.ladder(transport.timeline(real_run("5_small_window")))
    written = texts(figure)
    assert "SYN/ACK: up to 20 bytes, rwnd 64" in written
    assert "ACK" in written and "ACK -1" not in written          # the ACK of the handshake
    assert len(series(figure)["ACK"].x) == 3 * 4                 # one ACK for every DATA
    dynamic = texts(charts.ladder(transport.timeline(real_run("6_dynamic_size"))))
    assert any(text.startswith("ACK 7: up to 500 bytes") for text in dynamic)


def test_a_dropped_message_does_not_reach_the_server():
    traces = series(charts.ladder(transport.timeline(real_run("5_small_window"))))
    assert max(position for position in traces["dropped"].x if position is not None) < 1
    assert max(position for position in traces["DATA"].x if position is not None) == 1


def test_a_message_that_waited_in_the_network_is_drawn_as_a_slope():
    with_log = series(charts.ladder(transport.timeline(real_run("1_no_loss"))))["DATA"].y
    without = series(charts.ladder(transport.timeline(
        real_run("1_no_loss", change_client_log=no_log))))["DATA"].y
    assert with_log[0] < with_log[1]                 # it leaves, and arrives further down
    assert without[0] == without[1]                  # the capture knows only one moment


def test_an_event_of_the_server_has_its_time_too():
    table = transport.timeline(real_run("7_lost_handshake"))
    lost = table[(table["type"] == "DROPPED") & (table["sender"] == "server")]
    assert list(lost["details"]) == ["SYN/ACK", "FIN/ACK"]
    written = texts(charts.ladder(table))
    for time in lost["time"]:
        assert f"{time:.3f} s · only in the log" in written


def test_the_legend_of_the_ladder_does_not_cover_the_title():
    """It has six names, so in a narrow window it takes two rows."""
    layout = charts.ladder(transport.timeline(real_run("2_controlled_loss"))).layout
    assert (layout.legend.yref, layout.legend.yanchor) == ("container", "top")     # it grows down
    title, legend = ((1 - place.y) * layout.height for place in (layout.title, layout.legend))
    assert legend - title >= 12                      # pixels from the middle of the title
    assert layout.margin.t - legend >= 2 * 19        # two rows, above the first message


# ---------------------------------------------------------------------------
# Over time
# ---------------------------------------------------------------------------
def test_the_segments_over_time():
    traces = series(charts.segments_over_time(real_run("2_controlled_loss")))
    assert list(traces["dropped"].y) == [5, 12]
    assert list(traces["retransmission"].y) == [5, 12]
    assert len(traces["DATA"].y) == 11
    assert list(traces["timeout"].y) == [12]
    assert max(traces["ACK"].y) == 12


def test_the_segments_without_a_log():
    traces = series(charts.segments_over_time(real_run("2_controlled_loss", change_client_log=no_log)))
    assert "dropped" not in traces and "timeout" not in traces
    assert len(traces["retransmission"].y) == 2


@pytest.mark.parametrize("name", ["3_cubic", "4_compound"])
def test_the_window_over_time(name):
    run = real_run(name)
    traces = series(charts.window_over_time(run))
    line = traces[transport.algorithm(run)]
    changes = transport.window_changes(run)
    assert list(line.y[:-1]) == list(changes["new"])           # the last point closes the line
    # a marker for every cut of the window, at the height from which it fell
    for cause, name_in_legend in (("loss", "loss (3 duplicate ACKs)"), ("timeout", "timeout")):
        cuts = changes[changes["cause"] == cause]
        assert len(cuts) > 0
        assert list(traces[name_in_legend].y) == list(cuts["old"])


def test_the_two_windows_of_compound_are_shown_separately():
    run = real_run("4_compound")
    traces = series(charts.window_over_time(run))
    assert list(traces["cwnd"].y[:-1]) == list(transport.window_changes(run)["cwnd"])
    assert "cwnd" not in series(charts.window_over_time(real_run("3_cubic")))


def test_the_round_trip_time():
    traces = series(charts.round_trip_times(real_run("4_compound")))
    assert min(traces["RTT"].y) == transport.summary(real_run("4_compound"))["min_rtt_ms"]


def test_the_name_of_the_base_rtt_line_is_not_covered_by_points():
    figure = charts.round_trip_times(real_run("3_cubic"))
    label, (bottom, top) = figure.layout.annotations[0], figure.layout.yaxis.range
    lowest, highest = min(series(figure)["RTT"].y), max(series(figure)["RTT"].y)
    assert label.yanchor == "top"                                # it hangs below the line
    assert (lowest - bottom) / (top - bottom) > 0.1              # and there is an empty place for it
    assert highest < top


@pytest.mark.parametrize("name", ["2_controlled_loss", "9_broken_timeout"])
def test_the_charts_of_a_run_have_the_same_time_axis(name):
    """Then a cut of the window is exactly below the segment that was lost."""
    run = real_run(name)
    first, *others = [chart(run).layout.xaxis.range for chart in (
        charts.segments_over_time, charts.window_over_time, charts.round_trip_times)]
    assert others == [first, first]
    assert first[0] <= 0 and first[1] >= run.messages["time"].max()


def test_the_window_is_drawn_until_the_closing():
    """After the first ACK this run gets no new one, but the window is there for 3 more seconds."""
    line = series(charts.window_over_time(real_run("9_broken_timeout")))["CUBIC"]
    assert max(line.x) > 3


def test_a_run_without_a_log_has_no_window_chart():
    run = real_run("1_no_loss", change_client_log=no_log)
    assert charts.window_over_time(run) is None
    assert charts.round_trip_times(run) is None


# ---------------------------------------------------------------------------
# Two runs
# ---------------------------------------------------------------------------
def test_two_runs_side_by_side():
    runs = {"CUBIC": real_run("3_cubic"), "Compound TCP": real_run("4_compound")}
    windows = charts.compare_windows(runs)
    assert {"CUBIC", "Compound TCP"} <= set(series(windows))
    assert windows.layout.yaxis.range == windows.layout.yaxis2.range      # the same scale
    assert windows.layout.xaxis2.range[1] >= 14.4                         # as long as the slower run
    progress = series(charts.compare_progress(runs))
    assert max(progress["CUBIC"].y) == max(progress["Compound TCP"].y) == 400
    assert max(progress["CUBIC"].x) > max(progress["Compound TCP"].x)


def test_two_runs_of_the_same_algorithm_get_different_colours():
    runs = {"first": real_run("1_no_loss"), "second": real_run("2_controlled_loss")}
    traces = series(charts.compare_progress(runs))
    assert traces["first"].line.color != traces["second"].line.color
