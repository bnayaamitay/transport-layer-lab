"""
transport_charts.py - V3: charts of the reliable UDP protocol
=============================================================
One run:
    ladder              every message between the client and the server, like in a textbook
    segments_over_time  which segment was sent when, and how far the ACKs are
    window_over_time    the congestion window, with the losses and timeouts that cut it
    round_trip_times    what the delay-based part of Compound TCP measures

Two runs next to each other:
    compare_windows     the two windows, on the same scale
    compare_progress    the acknowledged data over time

The colours were checked for colour blindness. Colour is never the only signal: lost
messages, retransmissions and timeouts also have their own marker shapes and a legend.
"""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots

import transport
from charts import BASE_LAYOUT, COLOR_MAIN
from transport import ACK, DATA, FIN, Run

COLOR_DATA = COLOR_MAIN             # blue
COLOR_AGAIN = "#0A8A5F"             # green: the message that repairs a loss
COLOR_LOST = "#D70015"              # red: something went wrong
COLOR_QUIET = "#6E6E73"             # grey: ACKs, limits, everything that is not the story
COLOR_INK = "#1D1D1F"

ALGORITHM_COLORS = {"CUBIC": COLOR_MAIN, "Compound TCP": "#E8590C", "unknown algorithm": COLOR_QUIET}
WASH = {"Compound TCP": "rgba(232, 89, 12, .14)"}       # the area of cwnd inside the window

LEGEND = dict(orientation="h", yanchor="bottom", y=1.0, x=0)
MARGIN = {**BASE_LAYOUT["margin"], "t": 84}             # room for the title and the legend above


def _layout(**changes) -> dict:
    """
    The layout of all the charts of the dashboard, with changes for one chart.

    Args:
        changes: layout settings that replace the common ones, e.g. height=420.
    Returns:
        Arguments for fig.update_layout().
    """
    return {**BASE_LAYOUT, "legend": LEGEND, "margin": MARGIN, **changes}


def _limit_line(fig: go.Figure, value: float, text: str, side: str = "top", **place) -> None:
    """
    A dashed line for a limit, with its name.

    Args:
        fig: the chart.
        value: the height of the line.
        text: its name.
        side: "top" or "bottom": where the name is, above the line or below it.
        place: row / col in a figure with panels.
    """
    fig.add_hline(y=value, line=dict(color=COLOR_QUIET, width=1.5, dash="6px,4px"), layer="below",
                  annotation=dict(text=text, font_color=COLOR_QUIET, font_size=12),
                  annotation_position=f"{side} right", **place)


# ---------------------------------------------------------------------------
# The ladder
# ---------------------------------------------------------------------------

LINE_HEIGHT = 25                    # pixels between two moments
TITLE_AT, LEGEND_AT, LADDER_AT = 42, 60, 104        # pixels from the top; the legend may take two rows
ARROW = dict(symbol="arrow", angleref="previous")
LADDER_STYLES = {                   # name in the legend -> (colour, marker at the end of the line)
    DATA: (COLOR_DATA, ARROW),
    transport.RETRANSMISSION: (COLOR_AGAIN, ARROW),
    ACK: (COLOR_QUIET, ARROW),
    "handshake and closing": (COLOR_INK, ARROW),
    "dropped": (COLOR_LOST, dict(symbol="x")),
    "timeout or loss noticed": (COLOR_LOST, dict(symbol="hourglass")),
}


def _ladder_kind(row) -> str:
    """
    What kind of arrow a row of the timeline gets.

    Args:
        row: the row.
    Returns:
        A key of LADDER_STYLES.
    """
    if row.type == "DROPPED":
        return "dropped"
    if row.type in ("TIMEOUT", "LOSS"):
        return "timeout or loss noticed"
    if row.type == DATA:
        return transport.RETRANSMISSION if row.attempt > 1 else DATA
    if row.type == ACK and row.sender == "server":
        return ACK
    return "handshake and closing"


def _ladder_label(row) -> str:
    """
    What is written on the arrow of a row.

    Args:
        row: a row of the timeline.
    Returns:
        For example "M1, attempt 2", "ACK 0" or "SYN". For a timeout or a loss, its text
        from the log in bold.
    """
    if row.type in ("TIMEOUT", "LOSS"):
        return f"<b>{row.marks}</b>"
    label = row.details if row.type == "DROPPED" else row.type          # the type of the message
    if not pd.isna(row.seq):
        label = f"M{row.seq}" + (f" part {row.part}" if row.part else "")
    elif label == ACK and row.sender == "server":
        label = f"ACK {row.ack}"
    if not pd.isna(row.attempt) and row.attempt > 1:
        label += f", attempt {row.attempt}"
    if not pd.isna(row.max_msg_size):
        label += f": up to {row.max_msg_size} bytes"
    if not pd.isna(row.rwnd):
        label += f", rwnd {row.rwnd}"
    return label


def _number_moments(rows: list) -> tuple[dict[tuple[int, str], int], int]:
    """
    Give every moment of the ladder a line of its own, in the order of time.

    Args:
        rows: the rows of the timeline.
    Returns:
        ((row number, "leaves" or "arrives") -> line number, how many lines there are).
        A row that happens in one moment has no "arrives".
    """
    moments = []                                        # (time, row number, what happens)
    for number, row in enumerate(rows):
        moments.append((row.sent, number, "leaves"))
        if row.time != row.sent:
            moments.append((row.time, number, "arrives"))
    line_of = {(number, what): line for line, (_, number, what) in enumerate(sorted(moments))}
    return line_of, len(moments)


def _arrow_sides(row) -> tuple[int, int, float]:
    """
    Where the arrow of a row starts and ends. The client is at 0 and the server at 1.

    Args:
        row: a row of the timeline.
    Returns:
        (start, direction, end). The direction is 1 to the right and -1 to the left. A
        dropped message stops in the middle, and a timeout has no arrow at all.
    """
    start, direction = (0, 1) if row.sender == "client" else (1, -1)
    length = {"dropped": 0.5, "timeout or loss noticed": 0}.get(_ladder_kind(row), 1)
    return start, direction, start + direction * length


def _ladder_notes(row, leaves: int, arrives: int) -> list[tuple[float, int, str, str]]:
    """
    Everything that is written about a row: its name on the arrow, and the times at the sides.

    Args:
        row: a row of the timeline.
        leaves, arrives: the lines where its arrow starts and ends.
    Returns:
        (x, line, text, position of the text next to this point) for every text.
    """
    start, direction, _ = _arrow_sides(row)
    notes = [(start + direction * 0.012, leaves, _ladder_label(row),
              "top right" if direction == 1 else "top left")]
    if row.sender == "client":
        notes.append((-0.012, leaves, f"{row.sent:.3f} s", "middle left"))
    if row.source == "capture":
        mark = f" · <b>{row.marks}</b>" if row.marks and row.marks != "sent again" else ""
        notes.append((1.012, arrives, f"{row.time:.3f} s · frame {row.frame}{mark}", "middle right"))
    elif row.sender == "server":
        notes.append((1.012, leaves, f"{row.time:.3f} s · only in the log", "middle right"))
    return notes


def _draw_arrows(fig: go.Figure, rows: list, line_of: dict[tuple[int, str], int]) -> None:
    """
    Draw the arrows, one colour for every kind of row, and the texts next to them.

    Args:
        fig: the chart.
        rows: the rows of the timeline.
        line_of: from _number_moments().
    """
    arrows = {kind: dict(x=[], y=[], size=[]) for kind in LADDER_STYLES}
    notes = []
    for number, row in enumerate(rows):
        leaves = line_of[number, "leaves"]
        arrives = line_of.get((number, "arrives"), leaves)
        start, _, end = _arrow_sides(row)
        arrow = arrows[_ladder_kind(row)]
        arrow["x"] += [start, end, None]                # None separates this arrow from the next one
        arrow["y"] += [leaves, arrives, None]
        arrow["size"] += [0, 11, 0]                     # only the end of the line has a marker
        notes += _ladder_notes(row, leaves, arrives)

    for kind, (color, marker) in LADDER_STYLES.items():
        arrow = arrows[kind]
        if arrow["x"]:
            fig.add_scatter(x=arrow["x"], y=arrow["y"], name=kind, mode="lines+markers",
                            line=dict(color=color, width=2),
                            marker=dict(color=color, size=arrow["size"], opacity=1, **marker),
                            hoverinfo="skip")
    fig.add_scatter(x=[note[0] for note in notes], y=[note[1] for note in notes],
                    text=[note[2] for note in notes], textposition=[note[3] for note in notes],
                    mode="text", showlegend=False, hoverinfo="skip", cliponaxis=False,
                    textfont=dict(size=12, color=COLOR_INK))


def _draw_sides(fig: go.Figure, line_count: int) -> None:
    """
    Draw the two vertical lines of the ladder, with "client" and "server" above them.

    Args:
        fig: the chart.
        line_count: how many lines the ladder has.
    """
    for position, name in ((0, "client"), (1, "server")):
        fig.add_shape(type="line", x0=position, x1=position, y0=-0.8, y1=line_count - 0.4,
                      layer="below", line=dict(color=COLOR_QUIET, width=1.5))
        fig.add_annotation(x=position, y=-0.9, text=f"<b>{name}</b>", showarrow=False, yanchor="bottom")


def ladder(table: pd.DataFrame) -> go.Figure:
    """
    A ladder diagram: the client on the left, the server on the right, time goes down.

    Every moment gets its own line, so the distances are not proportional to the time.
    (Otherwise one second of waiting for a timer would squeeze everything else into one
    line.) The times are written on the two sides.

    Args:
        table: some rows of transport.timeline().
    Returns:
        The chart. A DATA message is a slope: it leaves the client, waits in the emulated
        network, and is captured when it arrives.

    Pseudocode:
        number the moments: every message that leaves or arrives gets a line
        for every row: an arrow from the line where it leaves to the line where it
                       arrives, its name on the arrow, and the times at the sides
        draw the client and the server as two vertical lines
    """
    rows = list(table.itertuples())
    line_of, line_count = _number_moments(rows)
    fig = go.Figure()
    _draw_arrows(fig, rows, line_of)
    _draw_sides(fig, line_count)
    fig.update_xaxes(visible=False, range=[-0.14, 1.72], fixedrange=True)
    fig.update_yaxes(visible=False, range=[line_count - 0.2, -2.2], fixedrange=True)
    height = LINE_HEIGHT * (line_count + 2) + LADDER_AT + 16
    fig.update_layout(title=dict(text="Message by message (time goes down, not to scale)",
                                 y=1 - TITLE_AT / height, yanchor="middle"),
                      **_layout(height=height, margin={**MARGIN, "t": LADDER_AT},
                                legend={**LEGEND, "yref": "container", "yanchor": "top",
                                        "y": 1 - LEGEND_AT / height}))
    return fig


# ---------------------------------------------------------------------------
# One run over time
# ---------------------------------------------------------------------------

def _time_axis(*runs: Run) -> dict:
    """
    The same time axis for every chart of a run, so that they can be read from top to bottom.

    Args:
        runs: the connections in the chart. The longest one decides where the axis ends.
    Returns:
        The settings of the x axis.
    """
    end = max(0.001, *(float(run.messages["time"].max()) for run in runs))
    return dict(title="Seconds", range=[-0.01 * end, 1.02 * end])


def segments_over_time(run: Run) -> go.Figure:
    """
    The number of every segment against the time it was seen.

    A steep cloud means a high rate, and a flat part means that the client was waiting.
    The grey line is the ACK: where it stops rising, a segment is missing.

    Args:
        run: the connection. Dropped messages and timeouts are shown only if it has a log.
    Returns:
        The chart.
    """
    table = transport.timeline(run)
    is_data = table["type"] == DATA
    acks = table[(table["type"] == ACK) & (table["sender"] == "server")]
    with_seq = table["seq"].notna()
    groups = (
        (DATA, table[is_data & (table["attempt"] == 1)], COLOR_DATA, "circle"),
        (transport.RETRANSMISSION, table[is_data & (table["attempt"] > 1)], COLOR_AGAIN, "diamond"),
        ("dropped", table[(table["type"] == "DROPPED") & with_seq], COLOR_LOST, "x"),
        ("timeout", table[(table["type"] == "TIMEOUT") & with_seq], COLOR_LOST, "hourglass"),
    )
    fig = go.Figure(go.Scatter(
        x=acks["time"], y=acks["ack"], name=ACK, mode="lines", customdata=acks["frame"],
        line=dict(color=COLOR_QUIET, width=2, shape="hv"),
        hovertemplate="ACK %{y}<br>%{x:.3f} s · frame %{customdata}<extra></extra>"))
    for name, rows, color, symbol in groups:
        if rows.empty:
            continue
        crowded = name == DATA and len(rows) > 150
        source = [f"frame {row.frame}" if row.source == "capture" else "only in the log"
                  for row in rows.itertuples()]
        fig.add_scatter(
            x=rows["time"], y=rows["seq"], name=name, mode="markers", customdata=source,
            marker=dict(color=color, symbol=symbol, size=5 if crowded else 9,
                        line=dict(color="white", width=0 if crowded else 1)),
            hovertemplate=f"{name} M%{{y}}<br>%{{x:.3f}} s · %{{customdata}}<extra></extra>")
    fig.update_layout(title="Segments over time", xaxis=_time_axis(run),
                      yaxis_title="Segment number", **_layout(height=420))
    return fig


def _mark_cuts(fig: go.Figure, changes: pd.DataFrame, legend: bool, **place) -> None:
    """
    Mark the losses and the timeouts that cut the window, each with its own shape.

    Args:
        fig: the chart.
        changes: from transport.window_changes().
        legend: False if the markers are already in the legend (second panel).
        place: row / col in a figure with panels.
    """
    for cause, label, symbol in (("loss", "loss (3 duplicate ACKs)", "triangle-down"),
                                 ("timeout", "timeout", "hourglass")):
        cuts = changes[changes["cause"] == cause]
        if cuts.empty:
            continue
        fig.add_scatter(x=cuts["time"], y=cuts["old"], name=label, mode="markers", legendgroup=label,
                        showlegend=legend, customdata=cuts[["seq", "new"]],
                        marker=dict(color=COLOR_LOST, symbol=symbol, size=10,
                                    line=dict(color="white", width=1)),
                        hovertemplate=(f"{label} of M%{{customdata[0]:.0f}}<br>"
                                       "%{y:.1f} → %{customdata[1]:.1f}<extra></extra>"), **place)


def _add_window(fig: go.Figure, run: Run, name: str, color: str, legend: bool = True, **place) -> None:
    """
    Draw the congestion window of one run as steps, with the events that cut it.

    Args:
        fig: the chart.
        run: a connection with a client log.
        name, color: of the line.
        legend: False if the markers are already in the legend (second panel).
        place: row / col in a figure with panels.

    Pseudocode:
        hold the last value of the window until the FIN
        Compound TCP: fill the area below cwnd, so that dwnd is what is above it
        draw the whole window as steps
        mark the losses and the timeouts
    """
    changes = transport.window_changes(run)
    fin = run.messages.loc[run.messages["type"] == FIN, "time"]
    end = max(changes["time"].iloc[-1], fin.min() if len(fin) else run.messages["time"].max())
    closing = pd.concat([changes, changes.iloc[[-1]].assign(time=end)])       # hold the last value

    if "dwnd" in changes:
        fig.add_scatter(x=closing["time"], y=closing["cwnd"], name="cwnd", mode="lines", fill="tozeroy",
                        line=dict(color=color, width=0, shape="hv"), fillcolor=WASH["Compound TCP"],
                        hovertemplate="cwnd %{y:.1f}<extra></extra>", **place)
    details = [", ".join(f"{key} {getattr(row, key):g}" for key in ("cwnd", "dwnd", "ssthresh", "w_max")
                         if key in closing and not pd.isna(getattr(row, key)))
               for row in closing.itertuples()]
    fig.add_scatter(x=closing["time"], y=closing["new"], name=name, mode="lines",
                    line=dict(color=color, width=2, shape="hv"),
                    customdata=list(zip(closing["cause"], details)),
                    hovertemplate="window %{y:.1f} (%{customdata[0]})<br>%{customdata[1]}<extra></extra>",
                    **place)
    _mark_cuts(fig, changes, legend, **place)


def _window_limit(run: Run) -> int:
    """
    The largest window that is possible in a run.

    Args:
        run: a connection with a client log.
    Returns:
        The smaller of window_size (client) and rwnd (server), in packets.
    """
    return min(transport.events(run, "START")[0]["window_size"],
               transport.events(run, "CONNECTED")[0]["rwnd"])


def window_over_time(run: Run) -> go.Figure | None:
    """
    The congestion window of one run. For Compound TCP the filled part is cwnd, and what
    is between it and the line is dwnd.

    Args:
        run: the connection.
    Returns:
        The chart, or None without a client log.
    """
    if transport.window_changes(run).empty:
        return None
    name, limit = transport.algorithm(run), _window_limit(run)
    fig = go.Figure()
    _limit_line(fig, limit, f"largest window allowed: {limit}")
    _add_window(fig, run, name, ALGORITHM_COLORS[name])
    fig.update_layout(title=f"Congestion window over time: {name}", xaxis=_time_axis(run),
                      yaxis_title="Packets", hovermode="x unified", **_layout(height=380))
    fig.update_yaxes(range=[0, limit * 1.12])
    return fig


def round_trip_times(run: Run) -> go.Figure | None:
    """
    The round trip time of every segment that was acknowledged on the first try.

    Args:
        run: the connection.
    Returns:
        The chart, or None without a client log. The dashed line is baseRTT, the lowest
        time that was measured: what is above it is waiting in the queue.
    """
    acks = [entry for entry in transport.events(run, "RECEIVED", status="new")
            if entry["rtt_ms"] is not None]
    if not acks:
        return None
    times = [entry["rtt_ms"] for entry in acks]
    lowest, highest = min(times), max(times)
    room = 0.2 * max(1.0, highest - lowest)         # an empty place below the line, for its name
    fig = go.Figure(go.Scatter(
        x=[entry["time"] - run.start for entry in acks], y=times,
        name="RTT", mode="markers", customdata=[entry["ack"] for entry in acks],
        marker=dict(color=ALGORITHM_COLORS[transport.algorithm(run)], opacity=0.55,
                    size=5 if len(acks) > 150 else 9),
        hovertemplate="M%{customdata}: %{y:.1f} ms<br>%{x:.3f} s<extra></extra>"))
    _limit_line(fig, lowest, f"baseRTT: {lowest:.1f} ms", side="bottom")
    fig.update_layout(title="Round trip time of every segment", xaxis=_time_axis(run),
                      yaxis_title="Milliseconds", showlegend=False,
                      **_layout(height=300, margin={**MARGIN, "t": 60}))
    fig.update_yaxes(range=[lowest - room, highest + room / 2])
    return fig


# ---------------------------------------------------------------------------
# Two runs
# ---------------------------------------------------------------------------

def _colors(runs: dict[str, Run]) -> dict[str, str]:
    """
    Choose a colour for every run.

    Args:
        runs: name -> connection.
    Returns:
        name -> colour: the one of its algorithm, or by order if both runs used the same algorithm.
    """
    colors = [ALGORITHM_COLORS[transport.algorithm(run)] for run in runs.values()]
    if len(set(colors)) < len(colors):
        colors = [ALGORITHM_COLORS["CUBIC"], ALGORITHM_COLORS["Compound TCP"]]
    return dict(zip(runs, colors))


def compare_windows(runs: dict[str, Run]) -> go.Figure:
    """
    The congestion windows of two runs, one above the other, with the same axes.

    Args:
        runs: name -> connection with a client log.
    Returns:
        The chart.
    """
    fig = make_subplots(rows=len(runs), cols=1, shared_xaxes=True, vertical_spacing=0.12,
                        subplot_titles=[f"<b>Congestion window over time: {name}</b>" for name in runs])
    fig.update_annotations(x=0, xanchor="left")             # like the titles of the other charts
    limits = [_window_limit(run) for run in runs.values()]
    for number, (name, run) in enumerate(runs.items(), start=1):
        _limit_line(fig, limits[number - 1], f"largest window allowed: {limits[number - 1]}",
                    row=number, col=1)
        _add_window(fig, run, name, _colors(runs)[name], legend=number == 1, row=number, col=1)
    fig.update_yaxes(range=[0, max(limits) * 1.15], title_text="Packets")
    fig.update_xaxes(**_time_axis(*runs.values()), row=len(runs), col=1)
    fig.update_layout(**_layout(height=620, legend={**LEGEND, "y": 1.07}))
    return fig


def compare_progress(runs: dict[str, Run]) -> go.Figure:
    """
    How much data was acknowledged at every moment. The steeper line is the faster run.

    Args:
        runs: name -> connection.
    Returns:
        The chart. A flat part is time that was lost waiting for a timer.
    """
    fig = go.Figure()
    for name, color in _colors(runs).items():
        table = transport.progress(runs[name])
        fig.add_scatter(x=table["time"], y=table["bytes"] / 1000, name=name, mode="lines",
                        line=dict(color=color, width=2),
                        hovertemplate=f"{name}: %{{y:,.0f}} KB<extra></extra>")
        fig.add_annotation(x=table["time"].iloc[-1], y=table["bytes"].iloc[-1] / 1000,
                           text=f"{name}: {table['time'].iloc[-1]:.1f} s", showarrow=False,
                           yanchor="bottom", xanchor="right", yshift=4)
    fig.update_layout(title="Acknowledged data over time", xaxis_title="Seconds since the first DATA",
                      yaxis_title="KB", hovermode="x unified", **_layout(height=360))
    return fig
