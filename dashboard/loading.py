"""
loading.py - V3: finding the captures and reading them together with their logs
===============================================================================
A recorded run is three files with one name:

    3_cubic.pcapng   3_cubic_client.jsonl   3_cubic_server.jsonl

The analysis of a file is cached, so a click in the dashboard does not read it again.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import streamlit as st

import transport
from pcap_analyzer import CaptureAnalysis, analyze_pcap

CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")
DASHBOARD = Path(__file__).resolve().parent
FOLDERS = (DASHBOARD.parent / "captures",       # the runs of our protocol (record.py)
           DASHBOARD / "captures")              # the samples of V2: HTTP and JSON over TCP


def capture_files(folders: tuple[Path, ...] = FOLDERS) -> list[Path]:
    """
    All the captures in some folders.

    Args:
        folders: where to look. A folder that does not exist is skipped.
    Returns:
        Their paths, folder by folder, and by name inside a folder.
    """
    return [path for folder in folders for path in sorted(folder.glob("*"))
            if path.suffix.lower() in CAPTURE_SUFFIXES]


def version_of(capture: Path) -> tuple[str, tuple[float, ...]]:
    """
    What identifies a recording: its path, and when the capture and its logs were written.

    The result is given to load_from_path. After a new recording with the same name the
    times are different, so the old analysis is not taken from the cache.

    Args:
        capture: the path of the capture.
    Returns:
        (the path as text, the time of the capture and of each log; 0 = there is no log).
    """
    files = [capture, *transport.log_paths(capture)]
    return str(capture), tuple(path.stat().st_mtime if path.exists() else 0.0 for path in files)


@st.cache_data(show_spinner="Parsing capture…")
def load_from_path(path: str, written: tuple[float, ...]) -> CaptureAnalysis:
    """
    Analyse a capture from the disk, with the logs that are next to it.

    Args:
        path: the capture.
        written: the times from version_of(). Not used here, but it is a part of the cache key.
    Returns:
        The analysed capture.
    """
    analysis = analyze_pcap(path)
    analysis.runs = transport.find_runs(analysis.packets, analysis.udp_messages,
                                        *transport.logs_next_to(Path(path)))
    return analysis


@st.cache_data(show_spinner="Parsing uploaded capture…")
def load_from_bytes(data: bytes, name: str, logs: list[bytes]) -> CaptureAnalysis:
    """
    Analyse an uploaded capture (it is written to a temporary file first).

    Args:
        data: the bytes of the uploaded file.
        name: its original file name.
        logs: the bytes of the logs that were uploaded with it, in any order.
    Returns:
        The analysed capture, named after the uploaded file.
    """
    with tempfile.NamedTemporaryFile(suffix=Path(name).suffix or ".pcap", delete=False) as tmp:
        tmp.write(data)
        tmp_path = tmp.name
    try:
        analysis = analyze_pcap(tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)
    analysis.file_name = name
    analysis.summary["file"] = name
    client_log, server_log = transport.sort_logs(
        [transport.read_log(log.decode("utf-8", errors="replace")) for log in logs])
    analysis.runs = transport.find_runs(analysis.packets, analysis.udp_messages, client_log, server_log)
    return analysis
