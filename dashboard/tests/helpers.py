# tests/helpers.py
"""
Shared helpers of the dashboard tests. Import this module first: it also makes the
modules of the dashboard importable.

Some tests compare the analysis with web recordings that are not part of this
repository, because they are large and personal. They are skipped, unless the
environment variable DASHBOARD_RECORDINGS names a folder that has them.
"""

import os
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import transport  # noqa: E402
from messages import decode, encode  # noqa: E402
from pcap_analyzer import analyze_pcap  # noqa: E402

FOLDERS = [ROOT / "captures", ROOT.parent / "captures",
           Path(os.environ.get("DASHBOARD_RECORDINGS", ROOT / "captures"))]


def capture_path(name: str) -> Path:
    """The path of a capture; skips the test if the file is not here."""
    for folder in FOLDERS:
        if (folder / name).exists():
            return folder / name
    pytest.skip(f"{name} is not in this repository")


CLIENT, SERVER = ("127.0.0.1", 50000), ("127.0.0.1", 5560)
CONN = 7
START = 1_000_000.0                      # epoch time of the first frame


def frame(time, sender, msg_type, payload=b"", **fields):
    """One captured message, for make_run()."""
    return time, sender, encode(msg_type, CONN, payload, **fields)


def event(time, name, **fields):
    """One line of a log, for make_run()."""
    return {"time": START + time, "event": name, "conn": CONN, **fields}


def make_run(frames, client_log=(), server_log=()):
    """
    Build a Run from messages written by hand, exactly as it is built from a capture.

    Args:
        frames: what frame() returns, in the order of the capture.
        client_log, server_log: what event() returns.
    """
    rows, udp_messages = [], {}
    for number, (time, sender, datagram) in enumerate(frames, start=1):
        source, target = (CLIENT, SERVER) if sender == "client" else (SERVER, CLIENT)
        rows.append({"frame": number, "time": START + time, "src": source[0], "sport": source[1],
                     "dst": target[0], "dport": target[1], "length": len(datagram) + 32})
        udp_messages[number] = decode(datagram)
    runs = transport.find_runs(pd.DataFrame(rows), udp_messages, list(client_log), list(server_log))
    assert len(runs) == 1
    return runs[0]


def _same(value):
    """Default of the change_... arguments of real_run()."""
    return value


def real_run(name, change_messages=_same, change_client_log=_same, change_server_log=_same):
    """
    The run of one recorded scenario. A test can break it, to see that a check notices.

    Args:
        name: the scenario, e.g. "5_small_window".
        change_messages: gets {frame: Message} and returns it changed.
        change_client_log, change_server_log: get the list of events and return it changed.
    """
    path = capture_path(f"{name}.pcapng")
    analysis = analyze_pcap(path)
    client_log, server_log = transport.logs_next_to(path)
    runs = transport.find_runs(analysis.packets, change_messages(dict(analysis.udp_messages)),
                               change_client_log(client_log), change_server_log(server_log))
    assert len(runs) == 1
    return runs[0]
