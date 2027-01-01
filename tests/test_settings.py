# tests/test_settings.py
"""
Tests for settings.py: the input file, the command line and the questions the
programs ask when they get neither.
"""
import argparse

import pytest

import settings
from settings import BadSetting, Settings

EXAMPLE_FILE = '''message:"./input.txt"
maximum_msg_size:400
window_size:4
timeout:5
dynamic message size:False
cc:cubic
'''


def write(tmp_path, text, name="config.txt", encoding="utf-8"):
    """Create an input file for a test, and return its path."""
    path = tmp_path / name
    path.write_text(text, encoding=encoding)
    return path


# -------------------------------------------------------------- input file ---
def test_the_example_input_file(tmp_path):
    values = settings.read_input_file(write(tmp_path, EXAMPLE_FILE))
    assert values == {"message": "./input.txt", "maximum_msg_size": 400, "window_size": 4,
                      "timeout": 5.0, "dynamic_message_size": False, "cc": "cubic"}


def test_network_conditions_in_the_input_file(tmp_path):
    values = settings.read_input_file(write(
        tmp_path, "loss_prob:0.05\ndelay_ms:20\nseed:7\ndrop: SYN, DATA 3, data 3\n"))
    assert values == {"loss_prob": 0.05, "delay_ms": 20.0, "seed": 7,
                      "drop": (("SYN", None), ("DATA", 3), ("DATA", 3))}


def test_defaults_for_settings_that_are_not_in_the_file():
    defaults = Settings()
    assert (defaults.loss_prob, defaults.delay_ms) == (0.02, 50.0)
    assert defaults.cc == "cubic" and defaults.dynamic_message_size is False


def test_spaces_case_comments_and_empty_lines_do_not_matter(tmp_path):
    text = "# a comment\n\n  Window Size : 8 \nCC: Compound\nDynamic_Message_Size: true\n"
    assert settings.read_input_file(write(tmp_path, text)) == {
        "window_size": 8, "cc": "compound", "dynamic_message_size": True}


def test_file_saved_by_notepad_with_a_bom_and_curly_quotes(tmp_path):
    path = write(tmp_path, "message:\u201c./input.txt\u201d\n", encoding="utf-8-sig")
    assert settings.read_input_file(path) == {"message": "./input.txt"}


def test_a_colon_inside_the_value_stays_in_the_value(tmp_path):
    path = write(tmp_path, 'message:"C:\\files\\input.txt"\n')
    assert settings.read_input_file(path) == {"message": "C:\\files\\input.txt"}


@pytest.mark.parametrize("line, reason", [
    ("windw_size:4", "unknown setting 'windw_size'"),
    ("window_size 4", "line 1"),
    ("window_size:", "window_size"),
    ("window_size:0", "window_size"),
    ("window_size:2.5", "window_size"),
    ("window_size:four", "window_size"),
    ("maximum_msg_size:0", "maximum_msg_size"),
    ("maximum_msg_size:70000", "maximum_msg_size"),       # does not fit in a UDP datagram
    ("timeout:0", "timeout"),
    ("timeout:-1", "timeout"),
    ("timeout:nan", "timeout"),
    ("timeout:inf", "timeout"),
    ("dynamic message size:maybe", "dynamic_message_size"),
    ("cc:reno", "cubic"),
    ("loss_prob:0.5", "loss_prob"),                       # the legal range is 0 to 0.1
    ("loss_prob:-0.1", "loss_prob"),
    ("delay_ms:-5", "delay_ms"),
    ("drop:PING", "drop"),
    ("drop:DATA x", "drop"),
    ("drop:DATA", "drop"),                                # which one?
    ("drop:DATA -1", "drop"),
    ("drop:SYN 3", "drop"),                               # only DATA and ACK have numbers
])
def test_bad_lines_are_refused_with_a_clear_reason(tmp_path, line, reason):
    with pytest.raises(BadSetting, match=reason):
        settings.read_input_file(write(tmp_path, line + "\n"))


def test_the_drop_list_as_text():
    text = "SYN, DATA 3, ACK -1"
    assert settings.drop_to_text(settings.parse_setting("drop", text)) == text
    assert settings.drop_to_text(()) == "none"


def test_the_word_that_is_shown_for_an_empty_drop_list_can_be_typed():
    assert settings.parse_setting("drop", "none") == ()
    assert settings.parse_setting("drop", " None ") == ()


def test_missing_input_file():
    with pytest.raises(BadSetting, match="no_such_file.txt"):
        settings.read_input_file("no_such_file.txt")


# ------------------------------------------------- file, command line, user ---
CLIENT = ("message", "text", "window_size", "cc")


def parse_command_line(names, argv):
    """Read these arguments as a program with these settings does."""
    parser = argparse.ArgumentParser()
    settings.add_arguments(parser, names)
    return parser.parse_args(argv)


def no_questions(prompt):
    """Instead of input(): the program must not ask the user anything."""
    raise AssertionError(f"asked the user: {prompt}")


def test_the_command_line_wins_over_the_input_file(tmp_path):
    config = write(tmp_path, EXAMPLE_FILE)
    args = parse_command_line(CLIENT, ["--config", str(config), "--cc", "compound"])
    result = settings.collect(args, CLIENT, ask=no_questions)
    assert result.cc == "compound"
    assert result.window_size == 4 and result.timeout == 5.0      # still from the file


def test_without_a_file_and_without_arguments_the_user_is_asked():
    answers = iter(["", "shalom", "8", ""])       # no file, typed text, window, default cc
    args = parse_command_line(CLIENT, [])
    result = settings.collect(args, CLIENT, ask=lambda prompt: next(answers))
    assert (result.message, result.text) == ("", "shalom")
    assert (result.window_size, result.cc) == (8, "cubic")


def test_a_bad_answer_is_asked_again(capsys):
    answers = iter(["zero", "0", "3"])
    args = parse_command_line(("window_size",), [])
    result = settings.collect(args, ("window_size",), ask=lambda prompt: next(answers))
    assert result.window_size == 3
    assert capsys.readouterr().out.count("window_size") == 2      # one explanation per bad answer


def test_bad_value_on_the_command_line():
    args = parse_command_line(CLIENT, ["--window-size", "0"])
    with pytest.raises(BadSetting, match="window_size"):
        settings.collect(args, CLIENT, ask=no_questions)


# ----------------------------------------------------- loading the message ---
def test_typed_text_is_sent_as_utf8():
    assert settings.load_message(Settings(text="שלום")) == "שלום".encode("utf-8")


def test_message_file_is_read_as_raw_bytes(tmp_path):
    path = tmp_path / "input.bin"
    path.write_bytes(b"line 1\r\nline 2\xff\x00")
    assert settings.load_message(Settings(message=str(path))) == b"line 1\r\nline 2\xff\x00"


def test_relative_path_is_also_searched_next_to_the_input_file(tmp_path, monkeypatch):
    (tmp_path / "scenario").mkdir()
    (tmp_path / "scenario" / "input.txt").write_bytes(b"next to the input file")
    monkeypatch.chdir(tmp_path)
    loaded = settings.load_message(Settings(message="./input.txt"), tmp_path / "scenario" / "c.txt")
    assert loaded == b"next to the input file"
    (tmp_path / "input.txt").write_bytes(b"in the current folder")
    loaded = settings.load_message(Settings(message="./input.txt"), tmp_path / "scenario" / "c.txt")
    assert loaded == b"in the current folder"


def test_no_message_at_all():
    with pytest.raises(BadSetting, match="message"):
        settings.load_message(Settings())


@pytest.mark.parametrize("path", ["missing.txt", "."])
def test_message_that_cannot_be_read(path):
    with pytest.raises(BadSetting, match="message"):
        settings.load_message(Settings(message=path))
