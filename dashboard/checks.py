"""
checks.py - V3: automatic checks of one run of the reliable UDP protocol
========================================================================
Every check asks one question about the run and answers it with a status, a short
explanation, and the frames or log events that the answer is based on:

    PASS      the rule was kept
    WARNING   the rule was not broken, but there is something to know: a message had to be
              sent again, or there is not enough information for a full answer
    FAIL      the rule was broken, and the evidence shows where

What the checks look at:

    the capture        handshake, sequence numbers, ACK numbers, content
    the log            congestion window
    both of them       window, message size, timeout -> retransmission, log and capture

The checks do not trust the program: they count again, from the messages and the events,
instead of reading the numbers that the client calculated for itself.
"""

from __future__ import annotations

import hashlib
from collections import deque
from dataclasses import dataclass

import transport
from messages import ACK, DATA, FIN, FIN_ACK, SYN, SYN_ACK
from transport import Run, identity

PASS, WARNING, FAIL = "PASS", "WARNING", "FAIL"

LOSS_KEEPS = {"cubic": 0.7, "compound": 0.5}     # the part of the window that is left after a loss
ROUNDING = 0.002                # the log keeps 3 digits after the point
TIMER_TOLERANCE = 0.1           # seconds between the end of a timer and its handling
NO_LIMIT = float("inf")

# (status, explanation, evidence). One evidence row: {"frame", "time", "what"}.
Answer = tuple[str, str, list[dict]]


@dataclass
class Check:
    """The answer to one question about a run."""
    name: str
    question: str
    status: str
    explanation: str
    evidence: list[dict]                # frame is None for an event that is only in the log


def _seen(row, what: str) -> dict:
    """
    Evidence from the capture.

    Args:
        row: a row of run.messages.
        what: what it shows.
    Returns:
        One evidence row (see Answer).
    """
    return {"frame": row.frame, "time": row.time, "what": what}


def _logged(run: Run, entry: dict, what: str, frame: int | None = None) -> dict:
    """
    Evidence from a log.

    Args:
        run: the connection.
        entry: the event.
        what: what it shows.
        frame: the frame of the same message, if there is one.
    Returns:
        One evidence row (see Answer).
    """
    return {"frame": frame, "time": entry["time"] - run.start, "what": what}


def _first(run: Run, msg_type: str, sender: str = ""):
    """
    Find the first message of a type in the capture.

    Args:
        run: the connection.
        msg_type: e.g. SYN.
        sender: "client" or "server" ("" = it does not matter).
    Returns:
        Its row in run.messages, or None.
    """
    return next((row for row in run.messages.itertuples()
                 if row.type == msg_type and sender in ("", row.sender)), None)


def _count(number: int, name: str) -> str:
    """
    A number with its noun, in singular or plural.

    Args:
        number: how many.
        name: the noun in singular, e.g. "segment".
    Returns:
        "1 segment" or "2 segments".
    """
    return f"{number} {name}" if number == 1 else f"{number} {name}s"


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------

def _handshake(run: Run) -> Answer:
    """
    SYN, SYN/ACK, ACK, and only then DATA.

    The ACK of the client can be lost. Then the first DATA completes the handshake,
    because a client sends it only after it got the SYN/ACK.

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).

    Pseudocode:
        no SYN                                        -> WARNING, the capture started later
        DATA before SYN/ACK                           -> FAIL
        DATA before ACK: the log says ACK was dropped -> WARNING
                         otherwise                    -> FAIL
        SYN or SYN/ACK had to be sent again           -> WARNING
    """
    syn, syn_ack, ack = _first(run, SYN), _first(run, SYN_ACK), _first(run, ACK, "client")
    data = _first(run, DATA) or _first(run, FIN)            # an empty message has no DATA
    if syn is None:
        return WARNING, "There is no SYN: the capture started after the handshake.", []
    steps = [_seen(row, what) for row, what in (
        (syn, "SYN"), (syn_ack, "SYN/ACK"), (ack, "ACK"), (data, "the first message after it")) if row]
    if data is None:
        return WARNING, "The capture ends before the client sent any data.", steps
    if syn_ack is None or data.frame < syn_ack.frame:
        return FAIL, "The client sent data before the server answered with SYN/ACK.", [
            _seen(data, f"{data.type} before SYN/ACK")]
    if ack is None or data.frame < ack.frame:
        if run.client_log and not transport.events(run, "DROPPED", type=ACK):
            return FAIL, "The client sent data without the ACK that completes the handshake.", [
                _seen(data, f"{data.type} without an ACK before it")]
        return WARNING, "The ACK of the client was lost. The first data completed the handshake.", steps
    if any(row.type in (SYN, SYN_ACK) and row.marks for row in run.messages.itertuples()):
        return WARNING, ("The handshake worked, but not on the first try: SYN or SYN/ACK did not "
                         "arrive in time and was sent again."), steps
    allowed = run.raw[syn_ack.frame]
    return PASS, ("SYN, SYN/ACK and ACK came in this order, and data only after them. The server allows "
                  f"{_count(allowed['max_msg_size'], 'byte')} in a message and {allowed['rwnd']} "
                  "messages in flight."), steps


# ---------------------------------------------------------------------------
# Sequence and ACK numbers, content
# ---------------------------------------------------------------------------

def _sequence_numbers(run: Run) -> Answer:
    """
    Segments are numbered 0, 1, 2, ... and a number always means the same bytes.

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).

    Pseudocode:
        first transmissions must come in rising order         (_order_problems)
        a retransmission must carry the same bytes as before  (_order_problems)
        no number may be missing, and none may be too large,
        by the number of segments in FIN                      (_fin_problems)
    """
    first_seen = {}                                         # seq -> the first row that carries it
    for row in run.messages[run.messages["type"] == DATA].itertuples():
        first_seen.setdefault(row.seq, row)
    fin = _first(run, FIN)
    problems = _order_problems(run) + (_fin_problems(run, fin, first_seen) if fin else [])
    if problems:
        return FAIL, "The segment numbers do not rise one by one with nothing missing.", problems
    if not fin:
        return WARNING, (f"{_count(len(first_seen), 'segment')} in the right order, but there is no "
                         "FIN, so the end of the run is missing."), []
    total = run.raw[fin.frame]["segments"]
    if total == 0:
        return PASS, "The message is empty, so there are no segments.", []

    text = f"{_count(total, 'segment')}, M0 to M{total - 1}, in order and with no missing number."
    late = [row for row in first_seen.values() if row.attempt > 1]
    if late:
        text += (f" {_count(len(late), 'segment')} can be seen only as a retransmission, because the "
                 "first copy was dropped before the capture.")
    return PASS, text, [_seen(row, f"M{row.seq} for the first time, attempt {row.attempt}")
                        for row in late]


def _order_problems(run: Run) -> list[dict]:
    """
    Look for new segments that are out of order, and for a number that changed its content.

    Args:
        run: the connection.
    Returns:
        Evidence for every problem.
    """
    problems, contents, highest_new = [], {}, -1
    for row in run.messages[run.messages["type"] == DATA].itertuples():
        if row.attempt == 1:
            if row.seq < highest_new:
                problems.append(_seen(row, f"M{row.seq} is new, but it comes after M{highest_new}"))
            highest_new = max(highest_new, row.seq)
        payload = run.raw[row.frame].payload
        if not row.part and contents.setdefault(row.seq, payload) != payload:
            problems.append(_seen(row, f"M{row.seq} carries other bytes than before"))
    return problems


def _fin_problems(run: Run, fin, first_seen: dict) -> list[dict]:
    """
    Compare the segments that were seen with the number of segments in FIN.

    Args:
        run: the connection.
        fin: the row of the FIN message.
        first_seen: segment number -> the first row that carries it.
    Returns:
        Evidence for every segment that is missing, or that FIN does not count.
    """
    total = run.raw[fin.frame]["segments"]
    counted = _count(total, "segment")
    missing = [_seen(fin, f"FIN counts {counted}, but M{seq} never appears in the capture")
               for seq in range(total) if seq not in first_seen]
    not_counted = [_seen(row, f"M{seq}, but FIN counts only {counted}")
                   for seq, row in first_seen.items() if seq >= total]
    return missing + not_counted


def _ack_numbers(run: Run) -> Answer:
    """
    Every DATA gets one ACK, with the highest segment that has nothing missing before it.

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).
    """
    if run.messages["type"].iloc[0] != SYN:
        return WARNING, ("The capture started in the middle, so it is not known what the server "
                         "already had."), []
    answered, unanswered, problems = _match_acks(run)
    if problems:
        return FAIL, (f"{_count(len(problems), 'ACK')} with a wrong number. An ACK must carry the "
                      "highest segment that has nothing missing before it."), problems
    if unanswered:
        return WARNING, (f"{_count(unanswered, 'DATA message')} without an ACK in the capture. "
                         "All the other ACK numbers are right."), []
    repeated = [row for row in run.messages.itertuples() if transport.DUPLICATE_ACK in row.marks]
    text = f"Each of the {_count(answered, 'DATA message')} got its own ACK, with the right number."
    if repeated:
        text += (f" {_count(len(repeated), 'duplicate ACK')}: the server repeated the last number "
                 "while a segment was missing.")
    return PASS, text, [_seen(row, f"duplicate ACK {row.ack}") for row in repeated]


def _match_acks(run: Run) -> tuple[int, int, list[dict]]:
    """
    Find the DATA message that every ACK answers.

    Args:
        run: the connection, captured from its beginning.
    Returns:
        (how many DATA messages got the right ACK, how many got no ACK, evidence for
        every ACK with a wrong number).

    Pseudocode:
        DATA               work out the right answer and remember it
        ACK of the server  must be the oldest answer that is still expected
                           (an answer that was skipped belongs to an ACK that was lost)
    """
    state, expected = transport.ServerState(), deque()
    answered, unanswered, problems = 0, 0, []
    for row in run.messages.itertuples():
        state.follow(run.raw[row.frame])
        if row.type == DATA:
            expected.append(state.highest)
        elif row.type == ACK and row.sender == "server":
            if row.ack in expected:
                while expected.popleft() != row.ack:
                    unanswered += 1
                answered += 1
            else:
                right = expected.popleft() if expected else state.highest
                problems.append(_seen(row, f"ACK {row.ack}, but the right answer is ACK {right}"))
    return answered, unanswered + len(expected), problems


def _content(run: Run) -> Answer:
    """
    Rebuild the message from the capture and compare its SHA-256 with the one in FIN.

    This is done by the dashboard itself. The answer of the server, in FIN/ACK, is
    checked too.

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).
    """
    fin, fin_ack = _first(run, FIN), _first(run, FIN_ACK)
    if fin is None:
        return WARNING, "There is no FIN in the capture, so there is nothing to compare with.", []
    sent = run.raw[fin.frame]
    evidence = [_seen(fin, f"FIN: {sent['bytes']} bytes, SHA-256 {sent['sha256'][:12]}...")]
    if fin_ack is not None:
        received = run.raw[fin_ack.frame]
        text = f"FIN/ACK: ok={received['ok']}, SHA-256 {received['sha256'][:12]}..."
        if not received["ok"] or received["sha256"] != sent["sha256"]:
            return FAIL, "The server says that it does not have the same bytes.", [_seen(fin_ack, text)]
        evidence.append(_seen(fin_ack, text))

    state = transport.server_state(run)
    if state.highest + 1 < sent["segments"]:
        return WARNING, (f"M{state.highest + 1} is not in the capture, so the message cannot be "
                         "rebuilt."), evidence
    content = state.content()
    digest = hashlib.sha256(content).hexdigest()
    if digest != sent["sha256"]:
        return FAIL, (f"The {len(content)} bytes that were rebuilt from the capture are not the ones "
                      f"that the client meant to send (SHA-256 {digest[:12]}...)."), evidence[:1]
    if fin_ack is None:
        return WARNING, "The content is right, but the answer of the server was not captured.", evidence
    return PASS, (f"The {len(content)} bytes that were rebuilt from the capture have the SHA-256 that "
                  "the client sent, and the server confirmed the same one."), evidence


# ---------------------------------------------------------------------------
# Window and message size
# ---------------------------------------------------------------------------

@dataclass
class _Limits:
    """The three limits of the window, as they are known at one moment of the log."""
    window_size: float = NO_LIMIT       # the user chose it
    rwnd: float = NO_LIMIT              # the server announced it
    congestion: float = NO_LIMIT        # the congestion window

    def update(self, entry: dict) -> None:
        """
        Take a new limit from an event. Other events change nothing.

        Args:
            entry: the next event of the client log.
        """
        if entry["event"] == "START":
            self.window_size = entry["window_size"]
        elif entry["event"] == "CONNECTED":
            self.rwnd = entry["rwnd"]
        elif entry["event"] == "WINDOW":
            self.congestion = max(int(entry["new"]), 1)

    def smallest(self) -> float:
        """The limit that counts. Returns: packets."""
        return min(self.window_size, self.rwnd, self.congestion)


def _most_without_ack(run: Run) -> int:
    """
    The window as the capture shows it.

    Args:
        run: the connection.
    Returns:
        The largest number of segments that were seen and not acknowledged yet.
    """
    most, highest_ack = 0, -1
    for row in run.messages.itertuples():
        if row.type == DATA:
            most = max(most, row.seq - highest_ack)
        elif row.type == ACK and row.sender == "server":
            highest_ack = max(highest_ack, row.ack)
    return most


def _segments_in_flight(run: Run, limits: _Limits) -> tuple[int, list[dict], list[dict]]:
    """
    Count the segments in flight every time the client sent a new one.

    Args:
        run: the connection, with a client log.
        limits: what is known before the log starts. It follows the log, so at the end
            it has the last limits.
    Returns:
        (the most segments in flight, evidence for that moment, evidence for every
        segment that was sent above the limit).

    Pseudocode, for the events of the log:
        START, CONNECTED, WINDOW  a limit changed
        a new ACK                 everything up to it is not in flight any more
        SEND, attempt 1           in flight = this segment - the last ACK;
                                  compare it with the smallest limit
    """
    frames = transport.frames_by_identity(run)
    highest_ack, most, most_seen, problems = -1, 0, [], []
    for entry in run.client_log:
        limits.update(entry)
        if entry["event"] == "RECEIVED" and entry.get("status") == "new":
            highest_ack = entry["ack"]
        elif entry["event"] == "SEND" and entry["type"] == DATA and entry["attempt"] == 1:
            in_flight = entry["seq"] - highest_ack
            evidence = _logged(run, entry, f"M{entry['seq']}: {in_flight} in flight, the limit is "
                                           f"{limits.smallest()} (window_size {limits.window_size}, "
                                           f"congestion window {limits.congestion})",
                               frames.get(identity(entry)))
            if in_flight > limits.smallest():
                problems.append(evidence)
            if in_flight > most:
                most, most_seen = in_flight, [evidence]
    return most, most_seen, problems


def _window(run: Run) -> Answer:
    """
    The client may not have more segments in flight than the smallest of three limits:
    the window that the user chose, rwnd of the server, and the congestion window.

    Only the log shows when the client decided to send, so the count is done there
    (_segments_in_flight). The capture gives a second count (_most_without_ack).

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).
    """
    rwnd = next((message["rwnd"] for message in run.raw.values() if message.type == SYN_ACK), NO_LIMIT)
    unacknowledged = _most_without_ack(run)
    in_capture = f"In the capture, at most {_count(unacknowledged, 'segment')} waited for an ACK."
    if unacknowledged > rwnd:
        return FAIL, f"{in_capture} The server allows {rwnd}.", []
    if not run.client_log:
        return WARNING, f"{in_capture} The window of the client is only in the log, and there is no log.", []

    limits = _Limits(rwnd=rwnd)
    most, most_seen, problems = _segments_in_flight(run, limits)
    if problems:
        return FAIL, (f"{_count(len(problems), 'segment')} left when the window was already "
                      "full."), problems
    return PASS, (f"At most {_count(most, 'segment')} in flight, and never more than the window at "
                  f"that moment (window_size {limits.window_size}, rwnd {limits.rwnd}). "
                  f"{in_capture}"), most_seen


def _message_size(run: Run) -> Answer:
    """
    No DATA message may carry more bytes than the server allows.

    A message waits in the emulated network before it is captured. When the size goes
    down in that time, a large message can appear after the ACK that forbids it, and this
    is legal. So the capture is compared with the largest size so far, and the log with
    the size that the client knew when it sent the message.

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).
    """
    sizes, changes, problems = _sizes_in_capture(run)
    problems += _too_large_in_log(run)
    if problems:
        return FAIL, "A message is larger than the server allows.", problems
    if not sizes:
        return WARNING, "The size that the server allows is not in the capture.", []

    data = run.messages[run.messages["type"] == DATA]
    if len(sizes) == 1:
        largest = int(data["size"].max()) if len(data) else 0
        return PASS, (f"The largest message carries {_count(largest, 'byte')}, and the server allows "
                      f"{sizes[0]}."), changes
    text = (f"The server changed the size {_count(len(sizes) - 1, 'time')}, between {min(sizes)} and "
            f"{max(sizes)} bytes, and the client always kept to it.")
    in_parts = data.loc[data["part"] != "", "seq"].nunique()
    if in_parts:
        text += (f" {_count(in_parts, 'segment')} had already been cut when the size went down, so the "
                 "retransmission was split into parts.")
    return PASS, text, changes


def _sizes_in_capture(run: Run) -> tuple[list[int], list[dict], list[dict]]:
    """
    Follow the size that the server announces, and compare every DATA message with the
    largest one so far.

    Args:
        run: the connection.
    Returns:
        (the sizes in the order they were announced, evidence for every change, evidence
        for every message that is too large).
    """
    sizes, changes, problems = [], [], []
    for row in run.messages.itertuples():
        announced = run.raw[row.frame].get("max_msg_size")
        if announced and (not sizes or announced != sizes[-1]):
            sizes.append(announced)
            changes.append(_seen(row, f"{row.type}: up to {announced} bytes from now on"))
        if row.type == DATA and sizes and row.size > max(sizes):
            problems.append(_seen(row, f"M{row.seq} has {row.size} bytes, the server allows {max(sizes)}"))
    return sizes, changes, problems


def _too_large_in_log(run: Run) -> list[dict]:
    """
    Compare every DATA message with the size that the client knew when it sent it.

    Args:
        run: the connection.
    Returns:
        Evidence for every message that is too large. Empty without a log.
    """
    frames, allowed, problems = transport.frames_by_identity(run), NO_LIMIT, []
    for entry in run.client_log:
        if entry["event"] == "CONNECTED":
            allowed = entry["max_msg_size"]
        elif entry["event"] == "MAX_MSG_SIZE":
            allowed = entry["new"]
        elif entry["event"] == "SEND" and entry["type"] == DATA and entry["len"] > allowed:
            problems.append(_logged(run, entry, f"M{entry['seq']} was sent with {entry['len']} bytes "
                                                f"when the server allowed {allowed}",
                                    frames.get(identity(entry))))
    return problems


# ---------------------------------------------------------------------------
# Timeout and congestion window
# ---------------------------------------------------------------------------

def _timeouts(run: Run) -> Answer:
    """
    Every timeout must lead to a retransmission of the same message.

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).

    Pseudocode:
        a timeout in the logs without the retransmission it must cause -> FAIL
        the client gave up after many attempts                         -> WARNING
        a timer did not run for the whole timeout                      -> WARNING
        the server already had a segment that was sent again           -> WARNING
    """
    if not run.client_log:
        return WARNING, ("A timeout happens inside the program, so it is only in the log, and there "
                         "is no log."), []
    proof, problems = _follow_timeouts(run)
    if problems:
        return FAIL, "A timeout did not lead to a retransmission.", problems

    text = "No timer ran out in this run."
    if proof:
        text = (f"{_count(len(proof), 'timeout')}, and {'it' if len(proof) == 1 else 'each one'} led to a "
                "retransmission of the same message.")
    errors = transport.events(run, "ERROR")
    if errors:
        return WARNING, f"{text} In the end the client gave up.", [
            _logged(run, entry, entry["reason"]) for entry in errors]
    wrong_timers = _wrong_timers(run)
    if wrong_timers:
        return WARNING, f"{text} But the timer did not run for the right time.", wrong_timers
    needless = [row for row in run.messages.itertuples()
                if transport.RETRANSMISSION in row.marks and transport.DUPLICATE_MESSAGE in row.marks]
    if needless:
        return WARNING, (f"{text} {_count(len(needless), 'retransmission')} not necessary: the server "
                         "already had the segment, and its ACK was late or lost."), [
            _seen(row, f"M{row.seq} again, but the server already had it") for row in needless]
    return PASS, text, proof


def _follow_timeouts(run: Run) -> tuple[list[dict], list[dict]]:
    """
    Look for the retransmission of every timeout, in the logs of both sides.

    The last timeout before the program gave up is skipped: nothing is sent after it.

    Args:
        run: the connection.
    Returns:
        (evidence for the timeouts that were handled, evidence for the others).
    """
    proof, problems = [], []
    for sender, log in (("client", run.client_log), ("server", run.server_log)):
        for position, entry in enumerate(log):
            following = log[position + 1:]
            gave_up = following and following[0]["event"] == "ERROR"
            if entry["event"] == "TIMEOUT" and not gave_up:
                found, evidence = _find_retransmission(run, sender, entry, following)
                (proof if found else problems).append(evidence)
    return proof, problems


def _find_retransmission(run: Run, sender: str, timeout: dict,
                         following: list[dict]) -> tuple[bool, dict]:
    """
    Look for the message that a timeout must cause.

    Args:
        run: the connection.
        sender: whose timer ran out, "client" or "server".
        timeout: the TIMEOUT event.
        following: the events after it in the same log.
    Returns:
        (was it found, evidence). The copy must be in the capture, unless the log says
        that this copy was dropped too.

    Pseudocode:
        the next time the log sends (or drops) the same message must be because of a timeout
        this copy, with the same attempt number, is in the capture -> found
        the log says that this copy was dropped                    -> found
        otherwise                                                  -> not found
    """
    name = transport.name_of(timeout)
    copies = [entry for entry in following if entry["event"] in ("SEND", "DROPPED")
              and transport.name_of(entry) == name]
    if not copies or copies[0].get("reason", "timeout") != "timeout":
        return False, _logged(run, timeout, f"{name}: timeout, but it was not sent again")
    again, attempt = copies[0], copies[0]["attempt"]
    text = f"{name} again because of a timeout, attempt {attempt}"
    for row in run.messages.itertuples():
        if (row.sender, row.type) == (sender, again["type"]) and row.attempt == attempt \
                and (row.type != DATA or row.seq == again["seq"]):
            return True, _logged(run, again, text, row.frame)
    if any(copy["event"] == "DROPPED" and copy["attempt"] == attempt for copy in copies):
        return True, _logged(run, again, f"{text}, and this copy was dropped too")
    return False, _logged(run, again, f"{text}, but it is not in the capture")


def _wrong_timers(run: Run) -> list[dict]:
    """
    Follow the one timer of the client, and measure how long it ran before every timeout.

        SEND       starts the timer if it is off; a retransmission always restarts it
        a new ACK  restarts it, or stops it when nothing is in flight

    Args:
        run: the connection, with a client log.
    Returns:
        Evidence for every timer that did not run for timeout_s (within TIMER_TOLERANCE).
    """
    started, highest_sent, wrong = None, -1, []
    for entry in run.client_log:
        if entry["event"] == "SEND" and entry["type"] == DATA:
            highest_sent = max(highest_sent, entry["seq"])
            if started is None or entry["attempt"] > 1:
                started = entry["time"]
        elif entry["event"] == "RECEIVED" and entry.get("status") == "new":
            started = entry["time"] if entry["ack"] < highest_sent else None
        elif entry["event"] == "TIMEOUT" and entry["type"] == DATA and started is not None:
            ran = entry["time"] - started
            if abs(ran - entry["timeout_s"]) > TIMER_TOLERANCE:
                wrong.append(_logged(run, entry, f"the timer of M{entry['seq']} ran for {ran:.3f} s "
                                                 f"instead of {entry['timeout_s']:g} s"))
    return wrong


def _congestion_window(run: Run) -> Answer:
    """
    Every change of the congestion window must follow the rules of the algorithm
    (the rules are in _rule_broken_by).

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).
    """
    changes = transport.events(run, "WINDOW")
    start = next(iter(transport.events(run, "START")), None)
    if not changes or start is None:
        return WARNING, "The congestion window is inside the client, so it is only in the log.", []
    keeps, problems, previous = LOSS_KEEPS[start["cc"]], [], None
    for change in changes:
        mistake = _rule_broken_by(change, previous, keeps)
        if mistake:
            problems.append(_logged(run, change, f"{change['cause']}: {mistake}"))
        previous = change["new"]
    if problems:
        return FAIL, "A change of the window does not follow the rules of the algorithm.", problems
    if len(changes) == 1:                                           # only the start value
        return PASS, f"The window did not change in this run ({start['cc']}).", []
    cuts = [change for change in changes if change["cause"] in ("loss", "timeout")]
    losses = sum(change["cause"] == "loss" for change in cuts)
    kinds = ((len(changes) - 1 - len(cuts), "step", "of growth"),
             (losses, "cut", f"to {keeps:.0%} after a loss"),
             (len(cuts) - losses, "cut", "to 1 after a timeout"))
    what = ", ".join(f"{_count(number, name)} {which}" for number, name, which in kinds if number)
    return PASS, f"{_count(len(changes) - 1, 'change')} of the window ({start['cc']}): {what}.", [
        _logged(run, change, f"{change['cause']} of M{change['seq']}: {change['old']:g} -> "
                             f"{change['new']:g}") for change in cuts]


def _rule_broken_by(change: dict, previous: float | None, keeps: float) -> str:
    """
    Compare one change of the window with the rules.

        any change   starts from the value that the change before it left
        loss         keeps 70% (CUBIC) or 50% (Compound) of the window, but at least 1
        timeout      goes back to 1
        slow start   adds at most 1 for an ACK

    Args:
        change: a WINDOW event of the log.
        previous: the window after the change before it (None = this is the first one).
        keeps: the part of the window that the algorithm keeps after a loss.
    Returns:
        What is wrong, or "" if the change is right.
    """
    old, new, cause = change["old"], change["new"], change["cause"]
    after_loss = max(keeps * old, 1)
    if previous is not None and abs(old - previous) > ROUNDING:
        return f"starts from {old:g}, but the window was {previous:g}"
    if cause == "loss" and abs(new - after_loss) > ROUNDING:
        return f"{old:g} -> {new:g}, and it should be {after_loss:g}"
    if cause == "timeout" and new != 1:
        return f"{old:g} -> {new:g}, and it should be 1"
    if cause == "slow start" and new - old > 1 + ROUNDING:
        return f"{old:g} -> {new:g}, more than 1 for one ACK"
    return ""


# ---------------------------------------------------------------------------
# The two sources against each other
# ---------------------------------------------------------------------------

def _message_name(key: tuple[int, int, str]) -> str:
    """
    Write the identity of a message as text.

    Args:
        key: (seq, attempt, part), e.g. (5, 2, "").
    Returns:
        For example "M5 attempt 2".
    """
    seq, attempt, part = key
    return f"M{seq} attempt {attempt}" + (f" part {part}" if part else "")


def _log_and_capture(run: Run) -> Answer:
    """
    The log and the capture are independent, so they must tell the same story.

        WIRE in the log       the message must be in the capture
        DROPPED in the log    the message must not be there
        DATA in the capture   the log must know about it

    Args:
        run: the connection.
    Returns:
        (status, explanation, evidence).
    """
    if not run.client_log:
        return WARNING, "There is no log to compare with, so losses cannot be verified.", []
    frames = transport.frames_by_identity(run)
    sent = {identity(entry): entry for entry in transport.events(run, "WIRE")}
    dropped = {identity(entry): entry for entry in transport.events(run, "DROPPED", type=DATA)}
    rows = {row.frame: row for row in run.messages.itertuples()}

    problems = [_seen(rows[frames[key]], f"{_message_name(key)} was dropped, but it is in the capture")
                for key in sorted(dropped.keys() & frames.keys())]
    problems += [_seen(rows[frames[key]], f"{_message_name(key)} is in the capture, but not in the log")
                 for key in sorted(frames.keys() - sent.keys() - dropped.keys())]
    problems += [_logged(run, sent[key], f"{_message_name(key)} was sent, but it is not in the capture")
                 for key in sorted(sent.keys() - frames.keys())]
    if problems:
        return FAIL, "The log and the capture do not tell the same story.", problems
    text = f"Each of the {_count(len(sent), 'DATA message')} that the log sent is in the capture"
    text += f", and nothing that it dropped ({len(dropped)}) is there." if dropped else "; nothing was dropped."
    difference = transport.clock_difference_ms(run)
    if difference is not None:
        text += f" The two clocks agree to {abs(difference):.1f} ms."
    return PASS, text, [_logged(run, entry, f"{_message_name(key)} was dropped ({entry['cause']}), and it is "
                                            "not in the capture") for key, entry in dropped.items()]


# ---------------------------------------------------------------------------
# All of them
# ---------------------------------------------------------------------------

CHECKS = {
    "Handshake": ("Did SYN, SYN/ACK and ACK come before the data?", _handshake),
    "Sequence numbers": ("Do the segment numbers rise one by one, with nothing missing?",
                         _sequence_numbers),
    "ACK numbers": ("Is every ACK the highest segment with nothing missing before it?", _ack_numbers),
    "Window": ("Did the client keep to the window?", _window),
    "Message size": ("Did the client keep to the message size of the server?", _message_size),
    "Timeout → retransmission": ("Did every timeout lead to a retransmission?", _timeouts),
    "Congestion window": ("Does the window change by the rules of the algorithm?", _congestion_window),
    "Log and capture": ("Do the log and the capture agree?", _log_and_capture),
    "Content": ("Did the server get exactly the same bytes?", _content),
}


def run_checks(run: Run) -> list[Check]:
    """
    Run all the checks.

    Args:
        run: one connection of a capture, with or without its logs.
    Returns:
        One Check per question, always in the same order.
    """
    return [Check(name, question, *check(run)) for name, (question, check) in CHECKS.items()]


def overall(results: list[Check]) -> str:
    """
    The worst status of all the checks.

    Args:
        results: from run_checks.
    Returns:
        FAIL if any check failed, else WARNING if there is any, else PASS.
    """
    return max((check.status for check in results), key=[PASS, WARNING, FAIL].index)
