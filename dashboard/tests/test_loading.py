# tests/test_loading.py
"""
Tests for loading.py: finding the captures and reading them together with their logs.
"""

import os
import shutil

import pytest

from helpers import ROOT, capture_path
import loading


def test_our_runs_come_before_the_samples_of_v2():
    names = [path.name for path in loading.capture_files()]
    assert names[:3] == ["1_no_loss.pcapng", "2_controlled_loss.pcapng", "3_cubic.pcapng"]
    assert names[-1] == "scenario3_server_down.pcapng"
    assert not [name for name in names if name.endswith(".jsonl")]


def test_a_missing_folder_is_not_an_error(tmp_path):
    """The dashboard can also be used alone, without the project around it."""
    assert loading.capture_files((tmp_path / "nothing here", tmp_path)) == []


def test_a_capture_is_read_with_its_logs():
    analysis = loading.load_from_path(*loading.version_of(capture_path("5_small_window.pcapng")))
    run, = analysis.runs
    assert len(run.messages) == 13
    assert run.client_log and run.server_log


def test_a_capture_without_our_protocol_has_no_runs():
    analysis = loading.load_from_path(*loading.version_of(capture_path("scenario1_server_only.pcapng")))
    assert analysis.runs == [] and analysis.summary["tcp_streams"] > 0


def test_a_new_recording_with_the_same_name_is_read_again(tmp_path):
    """The analysis is cached, but not after record.py replaced the file or a log."""
    copy = tmp_path / "run.pcapng"
    shutil.copy(capture_path("5_small_window.pcapng"), copy)
    assert len(loading.load_from_path(*loading.version_of(copy)).packets) == 13
    shutil.copy(capture_path("2_controlled_loss.pcapng"), copy)
    os.utime(copy, (1, 1))
    analysis = loading.load_from_path(*loading.version_of(copy))
    assert len(analysis.packets) == 31 and analysis.runs[0].client_log == []
    shutil.copy(capture_path("2_controlled_loss_client.jsonl"), tmp_path / "run_client.jsonl")
    assert loading.load_from_path(*loading.version_of(copy)).runs[0].client_log


@pytest.mark.parametrize("order", [("client", "server"), ("server", "client")])
def test_uploaded_files(order):
    logs = [capture_path(f"5_small_window_{program}.jsonl").read_bytes() for program in order]
    analysis = loading.load_from_bytes(capture_path("5_small_window.pcapng").read_bytes(), "mine.pcapng", logs)
    assert analysis.file_name == analysis.summary["file"] == "mine.pcapng"
    run, = analysis.runs
    assert run.client_log[0]["cc"] == "cubic" and "listening_on" not in run.client_log[0]
    assert run.server_log


def test_an_uploaded_capture_without_logs():
    data = capture_path("5_small_window.pcapng").read_bytes()
    run, = loading.load_from_bytes(data, "mine.pcapng", []).runs
    assert len(run.messages) == 13 and run.client_log == []


def test_the_folders_of_the_project():
    assert loading.FOLDERS == (ROOT.parent / "captures", ROOT / "captures")
