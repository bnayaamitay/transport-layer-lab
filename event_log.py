# event_log.py
"""
The log of a run: one JSON object per line in a file, and short lines on the screen.

    {"time": 1767080000.123456, "event": "SEND", "type": "DATA", "seq": 3, "attempt": 1, ...}

"time" is the wall clock, in seconds since 1970. Wireshark stamps the frames of a
capture with the same clock, so an event can be placed next to its frame.

The events:

    START, CONNECTED, END    the stages of the run
    SEND                     a message was sent (DATA: entered the emulated network)
    DROPPED                  the emulated network lost it, so it never reaches the wire
    WIRE                     a DATA message finished its delay and was really sent
    RECEIVED                 a message arrived, and what we did with it (status)
    TIMEOUT                  the retransmission timer ran out
    LOSS                     a loss that was found by three duplicate ACKs
    WINDOW                   the congestion window changed
    MAX_MSG_SIZE             the maximum message size changed
    IGNORED                  a datagram that is not part of the connection
    WARNING, ERROR           a setting that makes no sense, a run that failed
"""
import json
import threading
import time
from pathlib import Path
from typing import Any, Dict, Union

ALWAYS_PRINTED = ("START", "CONNECTED", "END", "WARNING", "ERROR")


class EventLog:
    """Writes events to a file and to the screen. May be used from several threads."""

    def __init__(self, program: str, path: Union[str, Path, None] = None, quiet: bool = False,
                 show_conn: bool = False):
        """
        Args:
            program:   "client" or "server", printed at the start of every line.
            path:      the log file (None = only the screen). Its folder is created.
            quiet:     print only the beginning and the end of the run. The file
                       always gets everything.
            show_conn: print the connection number on every line. The server needs
                       it, because it can talk to several clients at once.
        """
        self._program = program
        self._quiet = quiet
        self._show_conn = show_conn
        self._lock = threading.Lock()
        self._file = None
        if path is not None:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            # line buffering: nothing is lost if the program is stopped in the middle
            self._file = open(path, "w", encoding="utf-8", newline="\n", buffering=1)

    def __call__(self, event: str, **fields: Any) -> None:
        """
        Record one event, now.

        Args:
            event:  the name of the event (see the list at the top of this file).
            fields: everything worth knowing about it.
        """
        with self._lock:                      # also keeps the lines in order of time
            now = time.time()
            if self._file is not None:
                record = {"time": round(now, 6), "event": event, **fields}
                self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
            if not self._quiet or event in ALWAYS_PRINTED:
                self._print(now, event, fields)

    def _print(self, now: float, event: str, fields: Dict[str, Any]) -> None:
        """Print one event, unless it is only for the file. Args: see __call__()."""
        connection = ""
        if self._show_conn and "conn" in fields:
            connection = f"#{fields.pop('conn')}  "
        text = describe(event, fields)
        if text:
            clock = time.strftime("%H:%M:%S", time.localtime(now))
            print(f"[{self._program}] {clock}.{int(now * 1000) % 1000:03d}  {connection}{text}",
                  flush=True)

    def close(self) -> None:
        """Close the file."""
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    def __enter__(self) -> "EventLog":
        """"with EventLog(...) as log": gives the log itself."""
        return self

    def __exit__(self, *error: Any) -> None:
        """
        The end of the "with" block: close the file, also after an error.

        Args:
            error: the exception that ended the block, if there was one. It is not stopped here.
        """
        self.close()


# ======================================================================
# Events as text
# ======================================================================
def describe(event: str, fields: Dict[str, Any]) -> str:
    """
    One short line for the screen (START and END: one line per field).

        ->  sent      <-  received      xx  lost      !!  a problem was found

    Args:
        event:  the name of the event.
        fields: its fields.
    Returns:
        The text, or "" for an event that is only written to the file.
    """
    if event in ("SEND", "DROPPED", "RECEIVED"):
        arrow = {"SEND": "->", "DROPPED": "xx", "RECEIVED": "<-"}[event]
        return f"{arrow} {_name(fields)}{_details(event, fields)}"
    if event == "TIMEOUT":
        return f"!! TIMEOUT of {_name(fields)}"
    if event == "LOSS":
        return f"!! {_name(fields)} is lost: {fields['cause']}"
    if event == "WINDOW":
        return f"   window {fields['old']:.1f} -> {fields['new']:.1f}  ({fields['cause']})"
    if event == "MAX_MSG_SIZE":
        return f"   max_msg_size {fields['old']} -> {fields['new']}"
    if event in ("START", "END"):                           # many fields: one per line
        width = max(map(len, fields), default=0)
        return event + "".join(f"\n    {name:<{width}}  {value}" for name, value in fields.items())
    if event in ("CONNECTED", "IGNORED", "WARNING", "ERROR"):
        return f"{event}  " + ", ".join(f"{name}={value}" for name, value in fields.items())
    return ""


def _name(fields: Dict[str, Any]) -> str:
    """
    What an event is about, as short text.

    Args:
        fields: the fields of the event.
    Returns:
        "M3", "M3 part 1/2", "ACK 5", or the type of any other message, e.g. "SYN".
    """
    if "seq" in fields:
        part = f" part {fields['part']}/{fields['parts']}" if "part" in fields else ""
        return f"M{fields['seq']}{part}"
    if "ack" in fields:
        return f"ACK {fields['ack']}"
    return fields["type"]


def _details(event: str, fields: Dict[str, Any]) -> str:
    """
    The rest of the line of a message that was sent, lost or received.

    Args:
        event:  SEND, DROPPED or RECEIVED.
        fields: the fields of the event.
    Returns:
        Text that starts with two spaces, or "" if there is nothing to add.
    """
    if event == "DROPPED":
        return f"  DROPPED, {fields['cause']}"
    if fields["type"] == "DATA":
        size = f"  {fields['len']} bytes  "
        if event == "RECEIVED":
            return size + fields["status"]
        if fields["attempt"] == 1:
            return size + f"({fields['in_flight']} in flight, window {fields['window']})"
        return size + f"attempt {fields['attempt']} ({fields['reason']})"
    if "status" in fields:                                  # an ACK that the client received
        count = f" ({fields['count']})" if "count" in fields else ""
        rtt = f", RTT {fields['rtt_ms']:.1f} ms" if fields.get("rtt_ms") is not None else ""
        return f"  {fields['status']}{count}{rtt}"
    attempt = [f"attempt {fields['attempt']}"] if fields.get("attempt", 1) > 1 else []
    shown = [f"{name}={value}" for name, value in fields.items()
             if name not in ("type", "conn", "ack", "attempt", "sha256")]
    details = ", ".join(attempt + shown)
    return f"  {details}" if details else ""
