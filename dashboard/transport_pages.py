"""
transport_pages.py - V3: the Transport tab and the Compare tab
==============================================================
    Transport   one run of our reliable UDP protocol: its numbers, the automatic checks,
                the message process as a ladder and as a table, and the charts
    Compare     two recorded runs next to each other, normally CUBIC and Compound TCP

The calculations are in transport.py and checks.py. This file only shows them.
"""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import streamlit as st

import checks
import transport
import transport_charts as charts
from loading import capture_files, load_from_path, version_of
from transport import Run

BADGES = {checks.PASS: ":green-badge[:material/check: PASS]",
          checks.WARNING: ":orange-badge[:material/warning: WARNING]",
          checks.FAIL: ":red-badge[:material/close: FAIL]"}

LADDER_ROWS = 30                    # more than this is not readable as one picture
ROWS_BEFORE_EVENT = 4               # what is shown above the event that was chosen

MESSAGE_COLUMNS = ["frame", "time", "clock", "sender", "type", "seq", "ack", "size", "marks", "attempt",
                   "part", "length", "max_msg_size", "source"]
SECONDS = st.column_config.NumberColumn("time (s)", format="%.6f",
                                        help="Seconds since the first message, like in Wireshark")

DEFAULT_PAIR = ("3_cubic", "4_compound")


def _number(value: float | None, pattern: str = "{:,}") -> str:
    """
    A number as text.

    Args:
        value: the number, or None if it is not known (there is no log).
        pattern: how to write it, e.g. "{:.3f} s".
    Returns:
        The text, or a dash for None.
    """
    return "—" if value is None else pattern.format(value)


# ---------------------------------------------------------------------------
# The Transport tab
# ---------------------------------------------------------------------------

def _choose_run(runs: list[Run]) -> Run:
    """
    The run to show. There is a question only if the capture has more than one.

    Args:
        runs: the connections of the capture.
    Returns:
        The chosen one.
    """
    if len(runs) == 1:
        return runs[0]
    return st.selectbox("Connection", runs, key="connection",
                        format_func=lambda run: f"{run.client} → {run.server} (conn {run.conn})")


def _describe_conditions(run: Run) -> str:
    """
    The settings of a run in one line, from its log.

    Args:
        run: a connection with a client log.
    Returns:
        Markdown text. The parts are separated by " · ", and the first one is the algorithm.
    """
    values = transport.conditions(run)
    return (f"**{transport.algorithm(run)}** · {values['bytes']:,} bytes in messages of up to "
            f"{values['maximum_msg_size']} · window_size {values['window_size']} · timeout "
            f"{values['timeout']:g} s · loss {values['loss_prob']:.1%} · delay {values['delay_ms']:g} ms · "
            f"seed {values['seed']} · dropped on purpose: {values['drop']}")


def _show_numbers(run: Run) -> None:
    """
    The results of the run. The log and the capture are two sources, and both are shown.

    Args:
        run: the connection. Without a log, the numbers of the capture take the first place.
    """
    numbers = transport.summary(run)
    from_log = numbers["seconds"] is not None
    seconds, kbps, again = ((numbers["seconds"], numbers["throughput_kbps"], numbers["retransmissions"])
                            if from_log else
                            (numbers["capture_seconds"], numbers["capture_kbps"],
                             numbers["capture_retransmissions"]))
    columns = st.columns(6)
    columns[0].metric("Total time", _number(seconds, "{:.3f} s"))
    columns[1].metric("Throughput", _number(kbps, "{:,.1f} kbps"))
    columns[2].metric("Retransmissions", _number(again))
    columns[3].metric("Timeouts", _number(numbers["timeouts"]))
    columns[4].metric("Dropped", _number(numbers["dropped"]), help="Only the log knows about them")
    columns[5].metric("Average window", _number(numbers["average_window"], "{:.1f}"))
    if transport.conditions(run):
        st.caption(_describe_conditions(run))
    if from_log:
        st.caption(f"Counted again from the capture alone: {_number(numbers['capture_seconds'], '{:.3f} s')}, "
                   f"{_number(numbers['capture_kbps'], '{:,.1f} kbps')}, "
                   f"retransmissions: {numbers['capture_retransmissions']}.")
    if not run.client_log:
        st.info("There is no client log with this capture. Dropped messages, timeouts and the "
                "congestion window are known only to the program, so they are missing here.")


def _evidence_table(evidence: list[dict]) -> None:
    """
    The frames and the log events behind the answer of a check.

    Args:
        evidence: the evidence rows of one check.
    """
    table = pd.DataFrame(evidence).astype({"frame": "Int64"})
    st.dataframe(table, hide_index=True, width="stretch", height=min(320, 38 + 35 * len(table)),
                 column_config={"time": SECONDS, "what": st.column_config.TextColumn(width="large"),
                                "frame": st.column_config.NumberColumn(help="Empty: only in the log")})


def _show_checks(results: list[checks.Check]) -> None:
    """
    The automatic checks, one line for each.

    Args:
        results: from checks.run_checks. The evidence of a PASS is behind a button, and
            the evidence of a WARNING or a FAIL is shown at once.
    """
    passed = sum(check.status == checks.PASS for check in results)
    st.markdown(f"#### Automatic checks · {passed} of {len(results)} passed")
    with st.container(border=True):
        for check in results:
            status, name, text, button = st.columns([1.3, 2.3, 5.2, 1.5], vertical_alignment="center")
            status.markdown(BADGES[check.status])
            name.markdown(f"**{check.name}**", help=check.question)
            text.markdown(check.explanation)
            if not check.evidence:
                continue
            if check.status == checks.PASS:
                with button.popover("Show", help="The frames and events behind the answer"):
                    _evidence_table(check.evidence)
            else:
                _evidence_table(check.evidence)


def _events_in(table: pd.DataFrame) -> list[tuple[int, str]]:
    """
    The places in a run that are worth jumping to.

    Args:
        table: from transport.timeline.
    Returns:
        (row number, text) for the beginning and for every event that comes from a log.
    """
    places = [(0, "the beginning")]
    for number, row in enumerate(table.itertuples()):
        if row.source == "log":
            subject = f"M{row.seq}" if not pd.isna(row.seq) else row.details
            text = f"{subject} dropped: {row.marks}" if row.type == "DROPPED" else row.marks
            places.append((number, f"{row.time:.3f} s · {text}"))
    return places


def _show_ladder(table: pd.DataFrame) -> None:
    """
    The ladder of the run, or of a piece of it when the run is long.

    Args:
        table: from transport.timeline. Above LADDER_ROWS rows, the user chooses an event and
            the ladder starts a little before it.
    """
    st.markdown("#### The message process")
    start = 0
    if len(table) > LADDER_ROWS:
        places = dict(_events_in(table))
        start = st.selectbox(f"Show {LADDER_ROWS} rows, starting near", list(places), key="ladder_start",
                             format_func=lambda number: places[number])
        start = max(0, start - ROWS_BEFORE_EVENT)
    st.plotly_chart(charts.ladder(table.iloc[start:start + LADDER_ROWS]), width="stretch")
    st.caption("A DATA message is a slope: it leaves the client (time from the log), waits in the emulated "
               "network, and is captured when it goes out. A red cross never reached the network, so it is "
               "only in the log.")


def _show_charts(run: Run) -> None:
    """
    The run over time.

    Args:
        run: the connection. Without a log only the segments can be drawn.
    """
    for chart in (charts.segments_over_time(run), charts.window_over_time(run), charts.round_trip_times(run)):
        if chart is not None:
            st.plotly_chart(chart, width="stretch")


def _show_message_table(run: Run, table: pd.DataFrame) -> None:
    """
    All the messages, with filters by type and by marks.

    Args:
        run: the connection.
        table: from transport.timeline. Rows that come from a log have no frame number.
    """
    st.markdown("#### All the messages")
    types_column, marked_column = st.columns([4, 1.4], vertical_alignment="bottom")
    types = types_column.multiselect("Type", list(table["type"].unique()), key="message_types")
    only_marked = marked_column.toggle("Only marked", key="only_marked",
                                       help="Retransmissions, duplicates, gaps, and events of the logs")
    view = table.assign(clock=[datetime.fromtimestamp(run.start + time).strftime("%H:%M:%S.%f")
                               for time in table["time"]])
    if types:
        view = view[view["type"].isin(types)]
    if only_marked:
        view = view[view["marks"] != ""]
    st.write(f"Showing **{len(view):,}** of {len(table):,} rows")
    st.dataframe(view[MESSAGE_COLUMNS], hide_index=True, width="stretch", height=460,
                 column_config={"time": SECONDS, "size": st.column_config.NumberColumn(help="Bytes of data"),
                                "length": st.column_config.NumberColumn(help="Bytes of the whole frame"),
                                "marks": st.column_config.TextColumn(width=300)})


def show_transport_page(analysis) -> None:
    """
    One run of our protocol.

    Args:
        analysis: the capture (a CaptureAnalysis whose runs were found by loading.py).
    """
    if not analysis.runs:
        st.info("No messages of the reliable UDP protocol were found in this capture.")
        return
    run = _choose_run(analysis.runs)
    table = transport.timeline(run)
    _show_numbers(run)
    _show_checks(checks.run_checks(run))
    _show_ladder(table)
    _show_charts(run)
    _show_message_table(run, table)


# ---------------------------------------------------------------------------
# The Compare tab
# ---------------------------------------------------------------------------

# (name of the row, key of transport.summary, how to write the number)
COMPARISON = (
    ("Total time", "seconds", "{:.2f} s"),
    ("Throughput", "throughput_kbps", "{:,.1f} kbps"),
    ("Retransmissions", "retransmissions", "{}"),
    ("Timeouts", "timeouts", "{}"),
    ("Window cuts after 3 duplicate ACKs", "loss_cuts", "{}"),
    ("Time spent waiting for timers", "waiting_seconds", "{:.1f} s"),
    ("Time with a window below 4 packets", "small_window_share", "{:.0%}"),
    ("Average window", "average_window", "{:.1f} packets"),
    ("Largest window", "largest_window", "{:.0f} packets"),
    ("Median round trip time", "median_rtt_ms", "{:.1f} ms"),
)


def _choose_two_runs() -> dict[str, Run] | None:
    """
    Two select boxes with the recorded runs that have a log.

    Returns:
        name -> run. The name is the algorithm, or the file if both used the same one.
        None (and a message on the page) if there are no two different runs.
    """
    files = {path.stem: path for path in capture_files() if transport.log_paths(path)[0].exists()}
    if len(files) < 2:
        st.info("Two recorded runs with logs are needed. Record them with record.py.")
        return None
    names = list(files)
    chosen = []
    for column, label, key, default, other in zip(st.columns(2), ("First run", "Second run"),
                                                  ("first_run", "second_run"), DEFAULT_PAIR, (0, 1)):
        index = names.index(default) if default in names else other
        chosen.append(column.selectbox(label, names, index=index, key=key))
    if chosen[0] == chosen[1]:
        st.info("Choose two different runs.")
        return None
    runs = [load_from_path(*version_of(files[name])).runs[0] for name in chosen]
    algorithms = [transport.algorithm(run) for run in runs]
    return dict(zip(algorithms if algorithms[0] != algorithms[1] else chosen, runs))


def _show_conditions(first: Run, second: Run) -> None:
    """
    Are the two runs comparable? The same settings, and the same losses in the network.

    Args:
        first, second: the two runs.
    """
    of_first, of_second = transport.conditions(first), transport.conditions(second)
    different = [f"{name} ({of_first[name]} / {of_second[name]})" for name in of_first
                 if of_first[name] != of_second[name]]
    if different:
        st.markdown(f":orange-badge[:material/warning: DIFFERENT CONDITIONS] {', '.join(different)}. "
                    "The difference in the results does not come only from the algorithm.")
        return
    text = ":green-badge[:material/check: SAME CONDITIONS] Only the algorithm is different."
    lost = transport.lost_transmissions(first)
    if lost and lost == transport.lost_transmissions(second):
        text += (f" The network dropped the same {len(lost)} transmissions in both runs "
                 f"(number {', '.join(map(str, lost[:5]))}{'...' if len(lost) > 5 else ''}).")
    st.markdown(text)
    st.caption(_describe_conditions(first).split(" · ", 1)[1])


def show_compare_page() -> None:
    """Two recorded runs: their conditions, their numbers, the two windows and the progress."""
    runs = _choose_two_runs()
    if runs is None:
        return
    _show_conditions(*runs.values())
    numbers = {name: transport.summary(run) for name, run in runs.items()}
    st.dataframe(pd.DataFrame([{"": label, **{name: _number(values[key], pattern)
                                              for name, values in numbers.items()}}
                               for label, key, pattern in COMPARISON]),
                 hide_index=True, width="stretch", height=38 + 35 * len(COMPARISON))
    st.caption("With fewer than 4 packets in flight a loss cannot be followed by 3 duplicate ACKs, so the "
               "client must wait for the timer.")
    st.plotly_chart(charts.compare_windows(runs), width="stretch")
    st.plotly_chart(charts.compare_progress(runs), width="stretch")
