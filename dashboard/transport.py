"""
transport.py - V3: the message process of our reliable UDP protocol
===================================================================
Rebuilds one connection ("run") of the protocol from a capture:

    capture  ->  one row per message, with marks: retransmission, duplicate message,
                 duplicate ACK, gap in the sequence
    logs     ->  the events that a capture cannot show: a message that was dropped
                 before it reached the network, a timeout, the congestion window

The two sources describe the same run but are independent. They are connected by the
identity of the message (connection, segment number, attempt, part), which appears in
both, and not by guessing from the time.

The format of the messages is defined once, in messages.py of the project above this
folder, and the names of the log events in event_log.py.
"""

from __future__ import annotations

import json
import statistics
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

sys.path.append(str(Path(__file__).resolve().parent.parent))     # the protocol modules
from messages import ACK, DATA, FIN, FIN_ACK, SYN, SYN_ACK, BadMessage, Message, decode  # noqa: E402

PROTOCOL = "RUDP"               # the name in the "protocol" column of the packet table

RETRANSMISSION = "retransmission"
DUPLICATE_MESSAGE = "duplicate message"
DUPLICATE_ACK = "duplicate ACK"
OLD_ACK = "old ACK"
GAP = "gap"
REFUSED = "refused"
SENT_AGAIN = "sent again"

NUMBER_COLUMNS = ("seq", "ack", "attempt", "size", "max_msg_size", "rwnd")
# the header fields that have a column of their own; all the others are in "details"
OWN_COLUMN = {"seq", "ack", "attempt", "part", "parts", "len", "max_msg_size", "rwnd"}


@dataclass
class Run:
    """One connection of the protocol."""
    conn: int
    client: str                         # "127.0.0.1:50000"
    server: str
    start: float                        # epoch time of the first message in the capture
    messages: pd.DataFrame              # one row per message, in capture order
    raw: dict[int, Message]             # frame -> the message itself, with its payload
    client_log: list[dict] = field(default_factory=list)       # [] = there is no log
    server_log: list[dict] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Single messages (used by pcap_analyzer.py)
# ---------------------------------------------------------------------------

def read_message(payload: bytes) -> Message | None:
    """
    Read the payload of a UDP packet as a message of our protocol.

    Args:
        payload: the bytes after the UDP header.
    Returns:
        The message, or None if this is something else (DNS, QUIC, ...).
    """
    if not payload.startswith(b"{"):
        return None
    try:
        return decode(payload)
    except BadMessage:
        return None


def message_text(message: Message) -> str:
    """
    One line about a message, for the packet table.

    Args:
        message: the message.
    Returns:
        For example "DATA M1 attempt 2, 20 bytes" or "ACK 3".
    """
    if message.type == DATA:
        attempt = f" attempt {message['attempt']}" if message["attempt"] > 1 else ""
        part = f" part {message['part']}/{message['parts']}" if message.get("part") else ""
        return f"DATA M{message['seq']}{part}{attempt}, {len(message.payload)} bytes"
    if message.type == ACK:
        return f"ACK {message['ack']}"
    return message.type


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

def find_runs(packets: pd.DataFrame, udp_messages: dict[int, Message], client_log: list[dict],
              server_log: list[dict]) -> list[Run]:
    """
    Split the messages of a capture into connections.

    Args:
        packets: the packet table of the capture.
        udp_messages: frame -> message, for the frames that carry our protocol.
        client_log, server_log: the logs that were saved with the capture ([] = none).
    Returns:
        One Run per (connection number, pair of endpoints), in order of appearance.
    """
    groups: dict[tuple, list] = {}
    for packet in packets.itertuples():
        message = udp_messages.get(packet.frame)
        if message is not None:
            source = f"{packet.src}:{int(packet.sport)}"
            target = f"{packet.dst}:{int(packet.dport)}"
            key = (message.conn, frozenset((source, target)))
            groups.setdefault(key, []).append((packet, source, target, message))
    return [_build_run(rows, client_log, server_log) for rows in groups.values()]


def _find_client(rows: list) -> tuple[str, str]:
    """
    Decide who is the client. SYN, DATA and FIN come only from a client.

    Args:
        rows: (packet, source, target, message) of one connection.
    Returns:
        (client, server). If only ACKs were captured, the first sender is the client.
    """
    for _, source, target, message in rows:
        if message.type in (SYN, DATA, FIN):
            return source, target
        if message.type in (SYN_ACK, FIN_ACK):
            return target, source
    return rows[0][1], rows[0][2]


def _message_row(packet, sender: str, message: Message, start: float) -> dict:
    """
    One row of the message table (without the marks, which depend on the other messages).

    Args:
        packet: the row of the packet table that carried the message.
        sender: "client" or "server".
        message: the message.
        start: the time of the first message of the connection.
    Returns:
        The row. A field that this type of message does not have is None.
    """
    other_fields = [f"{name}={value}" for name, value in message.fields.items() if name not in OWN_COLUMN]
    return {
        "frame": packet.frame, "time": packet.time - start, "sender": sender, "type": message.type,
        "seq": message.get("seq"), "ack": message.get("ack"), "attempt": message.get("attempt"),
        "part": f"{message['part']}/{message['parts']}" if message.get("part") else "",
        "size": len(message.payload) if message.type == DATA else None,
        "length": packet.length, "max_msg_size": message.get("max_msg_size"),
        "rwnd": message.get("rwnd"), "details": ", ".join(other_fields),
    }


def _build_run(rows: list, client_log: list[dict], server_log: list[dict]) -> Run:
    """
    Build the message table of one connection.

    Args:
        rows: (packet, source, target, message) of the connection, in capture order.
        client_log, server_log: the whole logs; only the events of this connection are kept.
    Returns:
        The Run.
    """
    client, server = _find_client(rows)
    first_packet, _, _, first_message = rows[0]
    conn, start = first_message.conn, first_packet.time
    messages = pd.DataFrame([
        _message_row(packet, "client" if source == client else "server", message, start)
        for packet, source, _, message in rows])
    messages[list(NUMBER_COLUMNS)] = messages[list(NUMBER_COLUMNS)].astype("Int64")
    raw = {packet.frame: message for packet, _, _, message in rows}
    messages["marks"] = _find_marks(messages, raw)
    return Run(conn, client, server, start, messages, raw,
               [entry for entry in client_log if entry.get("conn") == conn],
               [entry for entry in server_log if entry.get("conn") == conn])


# ---------------------------------------------------------------------------
# What the server has
# ---------------------------------------------------------------------------

class ServerState:
    """
    Follows the messages of a capture and knows what the server must have after each one.

    It is written separately from receiver.py on purpose: the dashboard checks the
    server, so it has to reach the same ACK numbers and the same content by itself.
    """

    def __init__(self, first_seq: int = 0) -> None:
        """
        Args:
            first_seq: the first segment that matters. Not 0 only in a capture that
                       starts in the middle of a run.
        """
        self.highest = first_seq - 1                    # the ACK the server should send now
        self.segments: dict[int, bytes] = {}            # complete segments
        # segments in parts: (seq, attempt, how many parts) -> {part number: bytes}
        self._parts: dict[tuple[int, int, int], dict[int, bytes]] = {}
        self._largest: int | None = None                # what the server allows (None = not known)
        self._rwnd: int | None = None

    def follow(self, message: Message) -> str:
        """
        Take the next message of the capture, from either side.

        Args:
            message: the message.
        Returns:
            For DATA, what the server does with it: "" = it is new, DUPLICATE_MESSAGE,
            or REFUSED with the reason. "" for every other type.

        Pseudocode:
            not DATA: remember the size and the window that the server announces
            DATA:     refuse it if it is larger than the server allows
                      a segment that is already here is a duplicate
                      refuse it if it is too far ahead
                      only a part: wait until all the parts of this attempt are here
                      keep the segment, and move `highest` over everything with no gap
        """
        if message.type != DATA:
            # Messages that are already on their way when the size goes down are still
            # accepted, so the largest size so far is the one that counts.
            self._largest = max(self._largest or 0, message.get("max_msg_size") or 0) or None
            self._rwnd = message.get("rwnd") or self._rwnd
            return ""
        seq, payload = message["seq"], message.payload
        if self._largest is not None and len(payload) > self._largest:
            return f"{REFUSED}: larger than the server allows"
        if seq <= self.highest or seq in self.segments:
            return DUPLICATE_MESSAGE
        if self._rwnd is not None and seq > self.highest + self._rwnd:
            return f"{REFUSED}: outside the window of the server"
        if message.get("part"):
            arrived = self._parts.setdefault((seq, message["attempt"], message["parts"]), {})
            if message["part"] in arrived:
                return DUPLICATE_MESSAGE
            arrived[message["part"]] = payload
            if len(arrived) < message["parts"]:
                return ""
            payload = b"".join(arrived[number] for number in sorted(arrived))
        self.segments[seq] = payload
        while self.highest + 1 in self.segments:
            self.highest += 1
        return ""

    def missing_before(self, seq: int) -> list[int]:
        """
        The segments before one segment that did not arrive yet.

        Args:
            seq: the segment.
        Returns:
            Their numbers, in rising order.
        """
        return [number for number in range(self.highest + 1, seq) if number not in self.segments]

    def content(self) -> bytes:
        """
        The data that the server can already put together.

        Returns:
            The bytes of all the segments up to the first missing one.
        """
        return b"".join(self.segments[number] for number in range(self.highest + 1))


def server_state(run: Run) -> ServerState:
    """
    What the server has at the end of the capture.

    Args:
        run: the connection.
    Returns:
        The state after all the messages.
    """
    state = ServerState()
    for message in run.raw.values():
        state.follow(message)
    return state


def _find_marks(messages: pd.DataFrame, raw: dict[int, Message]) -> list[str]:
    """
    Mark what is unusual about every message.

    Args:
        messages: the message table of one run, in capture order.
        raw: frame -> the message itself.
    Returns:
        One text per row ("" = nothing special).

    Pseudocode:
        DATA:   attempt > 1                               -> retransmission
                the server already has it                 -> duplicate message
                the server does not accept it             -> refused
                an earlier segment is still missing       -> gap
        ACK from the server:
                the same number as the ACK before it      -> duplicate ACK
                a lower number                            -> old ACK
        others: attempt > 1                               -> sent again
    """
    first_seq = 0
    if messages["type"].iloc[0] != SYN and (messages["type"] == DATA).any():
        first_seq = messages["seq"].dropna().iloc[0]         # the beginning was not captured
    state, highest_ack = ServerState(first_seq), first_seq - 1
    result = []
    for row in messages.itertuples():
        marks = []
        answer = state.follow(raw[row.frame])
        if row.type == DATA:
            if row.attempt > 1:
                marks.append(RETRANSMISSION)
            if answer:
                marks.append(answer)
            missing = [] if answer.startswith(REFUSED) else state.missing_before(row.seq)
            if missing:
                marks.append(f"{GAP}: {_name_segments(missing)} missing")
        elif row.type == ACK and row.sender == "server":
            if row.ack == highest_ack:
                marks.append(DUPLICATE_ACK)
            elif row.ack < highest_ack:
                marks.append(OLD_ACK)
            highest_ack = max(highest_ack, row.ack)
        elif not pd.isna(row.attempt) and row.attempt > 1:
            marks.append(SENT_AGAIN)
        result.append(", ".join(marks))
    return result


def _name_segments(numbers: list[int], limit: int = 3) -> str:
    """
    Segment numbers as the subject of a sentence.

    Args:
        numbers: the segments, e.g. [1, 4].
        limit: how many of them to name.
    Returns:
        "M1, M4 are"; a long list is cut: "M0, M2, M3 and 3 more are".
    """
    names = ", ".join(f"M{number}" for number in numbers[:limit])
    if len(numbers) > limit:
        names += f" and {len(numbers) - limit} more"
    return f"{names} {'is' if len(numbers) == 1 else 'are'}"


# ---------------------------------------------------------------------------
# The logs
# ---------------------------------------------------------------------------

def read_log(text: str) -> list[dict]:
    """
    Read a log: one JSON object per line.

    Args:
        text: the content of the file.
    Returns:
        The events. A line that is not complete (a program that was stopped in the
        middle of writing it) is skipped.
    """
    events = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict) and "time" in entry and "event" in entry:
            events.append(entry)
    return events


def log_paths(capture: Path) -> tuple[Path, Path]:
    """
    Where the logs of a capture should be, whether they exist or not.

    Args:
        capture: e.g. captures/3_cubic.pcapng.
    Returns:
        (client log, server log), e.g. 3_cubic_client.jsonl and 3_cubic_server.jsonl
        in the same folder.
    """
    return (capture.with_name(f"{capture.stem}_client.jsonl"),
            capture.with_name(f"{capture.stem}_server.jsonl"))


def logs_next_to(capture: Path) -> tuple[list[dict], list[dict]]:
    """
    Read the logs that were saved with a capture.

    Args:
        capture: e.g. captures/3_cubic.pcapng.
    Returns:
        (client log, server log). A log that does not exist is an empty list.
    """
    client, server = (read_log(path.read_text(encoding="utf-8")) if path.exists() else []
                      for path in log_paths(capture))
    return client, server


def sort_logs(logs: list[list[dict]]) -> tuple[list[dict], list[dict]]:
    """
    Decide which log is from the client and which from the server (for uploaded files).

    Args:
        logs: the events of up to two logs, in any order.
    Returns:
        (client log, server log). Only the client has a congestion control algorithm,
        and only the server has an address it listens on.
    """
    client: list[dict] = []
    server: list[dict] = []
    for log in logs:
        if any(entry["event"] == "START" and "cc" in entry for entry in log):
            client = log
        elif any(entry["event"] == "START" and "listening_on" in entry for entry in log):
            server = log
    return client, server


def events(run: Run, name: str, **wanted) -> list[dict]:
    """
    Events of the client log.

    Args:
        run: the connection.
        name: the event name, e.g. "TIMEOUT".
        wanted: fields that must have this value, e.g. type="DATA".
    Returns:
        The matching events, in order.
    """
    return [entry for entry in run.client_log if entry["event"] == name
            and all(entry.get(key) == value for key, value in wanted.items())]


def name_of(entry: dict) -> str:
    """
    The message that a log event is about.

    Args:
        entry: the event.
    Returns:
        "M3" for DATA, or the type of a control message, e.g. "SYN".
    """
    return f"M{entry['seq']}" if "seq" in entry else entry["type"]


def _part_text(entry: dict) -> str:
    """
    The part of a log event, as it is written in the message table.

    Args:
        entry: the event.
    Returns:
        "1/3", or "" if the segment was not split.
    """
    return f"{entry['part']}/{entry['parts']}" if entry.get("part") else ""


def identity(entry: dict) -> tuple[int, int, str]:
    """
    What identifies a DATA message, in the log and in the capture.

    Args:
        entry: an event of the log about a DATA message.
    Returns:
        (seq, attempt, part).
    """
    return entry["seq"], entry["attempt"], _part_text(entry)


def frames_by_identity(run: Run) -> dict[tuple[int, int, str], int]:
    """
    Connect the messages of the log to the frames of the capture.

    Args:
        run: the connection.
    Returns:
        (seq, attempt, part) -> the frame that carried this message.
    """
    data = run.messages[run.messages["type"] == DATA]
    return {(int(row.seq), int(row.attempt), row.part): row.frame for row in data.itertuples()}


def frame_of(run: Run, seq: int, attempt: int, part: str = "") -> int | None:
    """
    Find the frame of one DATA message.

    Args:
        run: the connection.
        seq, attempt, part: what identifies the message (see identity).
    Returns:
        The frame number, or None if the message is not in the capture.
    """
    return frames_by_identity(run).get((seq, attempt, part))


def clock_difference_ms(run: Run) -> float | None:
    """
    How far the clock of the capture is from the clock of the log.

    Every DATA message is in both: the moment before sendto() in the log (WIRE), and
    the frame in the capture. The middle value of all the differences is the answer.

    Args:
        run: the connection.
    Returns:
        Milliseconds, or None without a log.
    """
    frames = frames_by_identity(run)
    times = dict(zip(run.messages["frame"], run.messages["time"]))
    differences = [run.start + times[frames[identity(entry)]] - entry["time"]
                   for entry in events(run, "WIRE") if identity(entry) in frames]
    return statistics.median(differences) * 1000 if differences else None


def _note_of(entry: dict) -> str | None:
    """
    What an event of a log adds to the story of the capture.

    Args:
        entry: the event.
    Returns:
        A short text for a dropped message, a timeout or a loss. None for any other
        event, because the capture shows it too, or because it is not about a message.
    """
    if entry["event"] == "DROPPED":
        return f"{entry['cause']}, never reached the network"
    if entry["event"] == "TIMEOUT":
        return f"the timer of {name_of(entry)} ran out after {entry['timeout_s']:g} s"
    if entry["event"] == "LOSS":
        return f"M{entry['seq']} is lost: {entry['cause']}"
    return None


def _rows_from_logs(run: Run) -> list[dict]:
    """
    The rows of the timeline that only the logs know about.

    Args:
        run: the connection.
    Returns:
        One row per event that has a note (see _note_of), first of the client and then
        of the server.
    """
    rows = []
    for program, log in (("client", run.client_log), ("server", run.server_log)):
        for entry in log:
            note = _note_of(entry)
            if note is None:
                continue
            time = entry["time"] - run.start
            rows.append({"time": time, "sender": program, "type": entry["event"],
                         "seq": entry.get("seq"), "ack": entry.get("ack"),
                         "attempt": entry.get("attempt"), "part": _part_text(entry), "sent": time,
                         "details": "" if "seq" in entry else entry.get("type", ""),
                         "marks": note, "source": "log"})
    return rows


def timeline(run: Run) -> pd.DataFrame:
    """
    The whole story in one table: the messages of the capture, and between them the
    events that only the logs know about.

    Args:
        run: the connection.
    Returns:
        The columns of run.messages, ordered by time, and two more: "source" ("capture"
        or "log"; rows from a log have no frame) and "sent", the time when the client
        sent a DATA message, before it waited in the emulated network. For everything
        else, and without a log, "sent" is equal to "time".

    Pseudocode:
        rows of the logs     = every dropped message, timeout and loss
        rows of the capture  = every message; "sent" of a DATA message comes from the
                               SEND event with the same identity
        put them together and sort by time
    """
    rows = _rows_from_logs(run)
    sent = {identity(entry): entry["time"] - run.start for entry in events(run, "SEND", type=DATA)}
    table = run.messages.assign(source="capture", sent=[
        sent.get((row.seq, row.attempt, row.part), row.time) if row.type == DATA else row.time
        for row in run.messages.itertuples()])
    if rows:
        from_log = pd.DataFrame(rows).reindex(columns=table.columns)
        from_log[list(NUMBER_COLUMNS)] = from_log[list(NUMBER_COLUMNS)].astype("Int64")
        table = pd.concat([table.astype({"frame": "Int64", "length": "Int64"}),
                           from_log.astype({"frame": "Int64", "length": "Int64"})])
    return table.sort_values("time", kind="stable").reset_index(drop=True)


# ---------------------------------------------------------------------------
# The numbers of a run
# ---------------------------------------------------------------------------

ALGORITHM_NAMES = {"cubic": "CUBIC", "compound": "Compound TCP"}


def algorithm(run: Run) -> str:
    """
    The name of the congestion control algorithm. It is only in the log.

    Args:
        run: the connection.
    Returns:
        "CUBIC", "Compound TCP", or "unknown algorithm" without a log.
    """
    start = events(run, "START")
    return ALGORITHM_NAMES[start[0]["cc"]] if start else "unknown algorithm"


def conditions(run: Run) -> dict:
    """
    Everything that must be equal in two runs before they can be compared.

    Args:
        run: a connection with a client log.
    Returns:
        name -> value; empty without a log.
    """
    start, connected = events(run, "START"), events(run, "CONNECTED")
    if not start or not connected:
        return {}
    return {"bytes": start[0]["bytes"], "maximum_msg_size": connected[0]["max_msg_size"],
            **{name: start[0][name] for name in ("window_size", "timeout", "loss_prob", "delay_ms",
                                                 "seed", "drop")}}


def window_changes(run: Run) -> pd.DataFrame:
    """
    The congestion window over time.

    Args:
        run: the connection.
    Returns:
        One row per WINDOW event of the log: time (seconds of the run), old, new, cause,
        and the variables of the algorithm. Empty without a log.
    """
    table = pd.DataFrame(events(run, "WINDOW"))
    if not table.empty:
        table["time"] -= run.start
    return table


def progress(run: Run) -> pd.DataFrame:
    """
    How much data was acknowledged at every moment, from the capture alone.

    Args:
        run: the connection.
    Returns:
        time (seconds since the first DATA) and bytes (acknowledged so far).
    """
    segments = server_state(run).segments
    bytes_until = [0]                                   # bytes_until[3] = bytes in the first 3 segments
    for number in sorted(segments):
        bytes_until.append(bytes_until[-1] + len(segments[number]))
    rows = run.messages
    started = rows.loc[rows["type"] == DATA, "time"].min()
    acks = rows[(rows["type"] == ACK) & (rows["sender"] == "server")
                & (rows["ack"] < len(bytes_until) - 1)]
    points = [(0.0, 0)] + [(row.time - started, bytes_until[row.ack + 1]) for row in acks.itertuples()]
    return pd.DataFrame(points, columns=["time", "bytes"])


def lost_transmissions(run: Run) -> list[int]:
    """
    Which of the DATA messages that the client sent were dropped, by their order.

    The emulated network draws one random number for every DATA message, so with the same
    loss_prob and seed the same positions are lost, also when the messages are different.

    Args:
        run: the connection.
    Returns:
        Positions, counted from 1. Empty without a log.
    """
    dropped = {identity(entry) for entry in events(run, "DROPPED", type=DATA)}
    return [position for position, entry in enumerate(events(run, "SEND", type=DATA), start=1)
            if identity(entry) in dropped]


SMALL_WINDOW = 4        # below it, a loss cannot be followed by three duplicate ACKs


def _window_use(changes: pd.DataFrame, end: float) -> tuple[float | None, float | None]:
    """
    How the window was used, where every value counts for as long as it lasted.

    Args:
        changes: what window_changes() returned.
        end: when the last value ended.
    Returns:
        (the mean window in packets, the part of the time below SMALL_WINDOW packets),
        or (None, None) if there was no time at all.
    """
    if changes.empty or end <= changes["time"].iloc[0]:
        return None, None
    lasted = (changes["time"].shift(-1).fillna(end) - changes["time"]).clip(lower=0)
    return (float((changes["new"] * lasted).sum() / lasted.sum()),
            float(lasted[changes["new"] < SMALL_WINDOW].sum() / lasted.sum()))


def _numbers_from_capture(run: Run) -> dict:
    """
    The numbers that can be counted without any log.

    Args:
        run: the connection.
    Returns:
        capture_seconds (from the first DATA to the last ACK), capture_kbps and
        capture_retransmissions. A number that cannot be calculated is None.
    """
    rows = run.messages
    data = rows[rows["type"] == DATA]
    acks = rows[(rows["type"] == ACK) & (rows["sender"] == "server")]
    seconds = kbps = None
    if len(data) and len(acks):
        seconds = acks["time"].max() - data["time"].min()
        size = sum(len(payload) for payload in server_state(run).segments.values())
        kbps = size * 8 / 1000 / seconds if seconds > 0 else None
    # the parts of one segment are one retransmission
    sent_again = data.loc[data["attempt"] > 1, ["seq", "attempt"]].drop_duplicates()
    return {"capture_seconds": seconds, "capture_kbps": kbps, "capture_retransmissions": len(sent_again)}


def _numbers_from_events(run: Run) -> dict:
    """
    The numbers that are calculated from the events of the client log.

    Args:
        run: the connection.
    Returns:
        loss_cuts, waiting_seconds, average_window, small_window_share, largest_window,
        min_rtt_ms and median_rtt_ms (see summary). None = there is no log, or no such event.
    """
    changes = window_changes(run)
    new_acks = events(run, "RECEIVED", status="new")
    average = small_share = loss_cuts = waiting = None
    if new_acks:
        average, small_share = _window_use(changes, new_acks[-1]["time"] - run.start)
    if run.client_log:
        loss_cuts = len(events(run, "WINDOW", cause="loss"))
        waiting = sum(entry["timeout_s"] for entry in events(run, "TIMEOUT", type=DATA))
    round_trips = [entry["rtt_ms"] for entry in new_acks if entry["rtt_ms"] is not None]
    return {
        "loss_cuts": loss_cuts, "waiting_seconds": waiting,
        "average_window": average, "small_window_share": small_share,
        "largest_window": None if changes.empty else float(changes["new"].max()),
        "min_rtt_ms": min(round_trips, default=None),
        "median_rtt_ms": statistics.median(round_trips) if round_trips else None,
    }


def summary(run: Run) -> dict:
    """
    The numbers of a run, each from the source that knows it.

    Args:
        run: the connection.
    Returns:
        From the capture: capture_seconds (from the first DATA to the last ACK),
            capture_kbps and capture_retransmissions.
        From the END event of the log: seconds, throughput_kbps, retransmissions,
            timeouts, dropped.
        Calculated from the other events of the log: loss_cuts (of the window, after three
            duplicate ACKs), waiting_seconds (the timers that ran out), average_window,
            largest_window, small_window_share, min_rtt_ms, median_rtt_ms.
        None = this source is missing.
    """
    end = next(iter(events(run, "END")), {})
    from_end = {name: end.get(name) for name in ("seconds", "throughput_kbps", "retransmissions",
                                                 "timeouts", "dropped")}
    return {**_numbers_from_capture(run), **from_end, **_numbers_from_events(run)}
