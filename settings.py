# settings.py
"""
Settings of a run: the input file, the command line and questions to the user.

The input file has one "name:value" line per setting:

    message:"./input.txt"
    maximum_msg_size:400
    window_size:4
    timeout:5
    dynamic message size:False
    cc:cubic
    loss_prob:0.02
    delay_ms:50
    seed:1

The client and the server can read the SAME file. Each one uses only the
settings that belong to it: the server needs the maximum message size, the
client needs all the rest.

Where a value comes from, strongest first:
    1. the command line      --cc compound
    2. the input file        --config input_config.txt
    3. the default in the Settings class
With no input file and no settings on the command line, the program asks the
user for every setting it needs.
"""
import argparse
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, NamedTuple, Optional, Sequence, Tuple, Union

import messages

# A UDP datagram over IPv4 holds up to 65,507 bytes, and our header needs some.
LARGEST_MSG_SIZE = 60_000
LARGEST_LOSS_PROB = 0.1

QUOTES = "\"'\u201c\u201d"          # straight quotes, and the curly ones editors insert

# One message to drop on purpose: ("DATA", 3), or ("SYN", None) when it has no number.
Drop = Tuple[str, Optional[int]]
NO_DROPS = "none"                               # how an empty list is written and read


class BadSetting(ValueError):
    """A setting is missing, unknown or has an illegal value."""


@dataclass
class Settings:
    """All the settings of a run, with their default values."""
    message: str = ""                      # path of the file to send
    text: Optional[str] = None             # or: a message the user typed
    maximum_msg_size: int = 400            # bytes of data in one DATA message
    dynamic_message_size: bool = False     # may the server change that size during the transfer?
    window_size: int = 4                   # messages the client may send without an ACK
    timeout: float = 5.0                   # seconds
    cc: str = "cubic"                      # congestion control: cubic or compound
    loss_prob: float = 0.02                # chance that a DATA message is lost
    delay_ms: float = 50.0                 # emulated network delay of a DATA message
    seed: int = 1                          # same seed = same losses and same delays
    drop: Tuple[Drop, ...] = ()            # controlled loss: messages to drop on purpose


# ======================================================================
# Turning text into a checked value
# ======================================================================
def _whole_number(smallest: Optional[int] = None, largest: Optional[int] = None) -> Callable[[str], int]:
    """
    Make a parser for whole numbers.

    Args:
        smallest, largest: the legal range (None = no limit).
    Returns:
        A function that turns text into an int, or raises ValueError.
    """
    def parse(text: str) -> int:
        """
        Text -> int.

        Args:
            text: the value as it was written.
        Returns:
            The number.
        Raises:
            ValueError: if it is not a whole number, or not inside the range.
        """
        value = int(text)
        if (smallest is not None and value < smallest) or (largest is not None and value > largest):
            raise ValueError
        return value
    return parse


def _number(is_legal: Callable[[float], bool]) -> Callable[[str], float]:
    """
    Make a parser for decimal numbers.

    Args:
        is_legal: tells whether a (finite) value is allowed.
    Returns:
        A function that turns text into a float, or raises ValueError.
    """
    def parse(text: str) -> float:
        """
        Text -> float.

        Args:
            text: the value as it was written.
        Returns:
            The number.
        Raises:
            ValueError: if it is not a number, is not finite ("nan", "inf"), or is_legal refuses it.
        """
        value = float(text)
        if not math.isfinite(value) or not is_legal(value):
            raise ValueError
        return value
    return parse


def _parse_bool(text: str) -> bool:
    """
    Text -> bool.

    Args:
        text: "True" or "False", in capital or small letters.
    Returns:
        The value.
    Raises:
        KeyError: for any other text.
    """
    return {"true": True, "false": False}[text.lower()]


def _parse_cc(text: str) -> str:
    """
    Read the name of a congestion control algorithm.

    Args:
        text: "cubic" or "compound", in capital or small letters.
    Returns:
        The name in small letters.
    Raises:
        ValueError: for any other name.
    """
    if text.lower() not in ("cubic", "compound"):
        raise ValueError
    return text.lower()


def _parse_drop(text: str) -> Tuple[Drop, ...]:
    """
    Read a list of messages to drop on purpose.

        "none": an empty list
        for every item between the commas:
            split it into a message type and a number
            refuse an unknown type, DATA without a number, a number that is too
            small, and a number after a type that has no numbers

    Args:
        text: message types separated by commas. DATA is followed by its
              sequence number, and an ACK of data by its ACK number, e.g.
              "SYN, DATA 3, ACK 5". ACK alone is the one that ends the handshake.
              "none" is an empty list.
    Returns:
        One (type, number) pair per item, e.g. (("SYN", None), ("DATA", 3)).
    Raises:
        ValueError: if an item is not legal.
    """
    if text.strip().lower() == NO_DROPS:
        return ()
    drops = []
    for item in filter(None, (part.strip() for part in text.split(","))):
        msg_type, _, number_text = item.upper().partition(" ")
        number = int(number_text) if number_text else None
        smallest = {messages.DATA: 0, messages.ACK: -1}.get(msg_type)       # None = has no numbers
        unknown_type = msg_type not in messages.REQUIRED_FIELDS
        number_missing = msg_type == messages.DATA and number is None
        illegal_number = number is not None and (smallest is None or number < smallest)
        if unknown_type or number_missing or illegal_number:
            raise ValueError
        drops.append((msg_type, number))
    return tuple(drops)


def drop_to_text(drop: Sequence[Drop]) -> str:
    """
    Write a list of controlled losses as text, for the log. The opposite of _parse_drop().

    Args:
        drop: (type, number) pairs, e.g. (("SYN", None), ("DATA", 3)).
    Returns:
        For example "SYN, DATA 3", or "none" for an empty list.
    """
    return ", ".join(msg_type if number is None else f"{msg_type} {number}"
                     for msg_type, number in drop) or NO_DROPS


class Option(NamedTuple):
    """How to read one setting, and how to explain it."""
    parse: Callable[[str], Any]     # text -> value; ValueError / KeyError if illegal
    help: str


OPTIONS: Dict[str, Option] = {
    "message": Option(str, "path of the file to send"),
    "text": Option(str, "the message itself, instead of a file"),
    "maximum_msg_size": Option(_whole_number(1, LARGEST_MSG_SIZE),
                               f"most bytes in one DATA message, 1 to {LARGEST_MSG_SIZE}"),
    "dynamic_message_size": Option(_parse_bool, "may the server change that size: true or false"),
    "window_size": Option(_whole_number(1), "messages in flight without an ACK, 1 or more"),
    "timeout": Option(_number(lambda value: value > 0), "seconds until a retransmission, above 0"),
    "cc": Option(_parse_cc, "congestion control: cubic or compound"),
    "loss_prob": Option(_number(lambda value: 0 <= value <= LARGEST_LOSS_PROB),
                        f"chance to lose a DATA message, 0 to {LARGEST_LOSS_PROB}"),
    "delay_ms": Option(_number(lambda value: value >= 0), "delay of a DATA message in ms, 0 or more"),
    "seed": Option(_whole_number(), "whole number; same seed = same losses"),
    "drop": Option(_parse_drop, 'messages to lose on purpose, e.g. "SYN, DATA 3"'),
}


def parse_setting(name: str, text: str) -> Any:
    """
    Turn the text of one setting into its value.

    Args:
        name: the setting, a key of OPTIONS.
        text: the value as it was written.
    Returns:
        The value.
    Raises:
        BadSetting: if the value is illegal; the message says what is legal.
    """
    try:
        return OPTIONS[name].parse(text)
    except (ValueError, KeyError) as error:
        raise BadSetting(f"{name}: illegal value {text!r} ({OPTIONS[name].help})") from error


# ======================================================================
# The three sources: input file, command line, user
# ======================================================================
def read_input_file(path: Union[str, Path]) -> Dict[str, Any]:
    """
    Read an input file.

    Capital letters, and the difference between "dynamic message size" and
    "dynamic_message_size", do not matter. Empty lines and lines that start
    with # are skipped. A misspelled name is an error: skipping it silently
    would run with a default value the user did not ask for.

        for every line that is not empty and not a comment:
            split it at the first ":" into a name and a text
            refuse a line without ":", and a name that is not a setting
            turn the text into a checked value

    Args:
        path: the input file.
    Returns:
        The settings that appear in the file.
    Raises:
        BadSetting: if the file cannot be read or a line is wrong.
    """
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise BadSetting(f"cannot read the input file {path}: {error}") from error

    values: Dict[str, Any] = {}
    for line_number, line in enumerate(lines, start=1):
        if not line.strip() or line.strip().startswith("#"):
            continue
        name, colon, text = line.partition(":")
        name = "_".join(name.lower().split())
        text = text.strip().strip(QUOTES)
        if not colon:
            raise BadSetting(f"line {line_number} of the input file is not name:value: {line!r}")
        if name not in OPTIONS:
            raise BadSetting(f"unknown setting {name!r} in line {line_number} of the input file "
                             f"(known: {', '.join(OPTIONS)})")
        values[name] = parse_setting(name, text)
    return values


def add_arguments(parser: argparse.ArgumentParser, names: Sequence[str]) -> None:
    """
    Add --config and one command-line option per setting.

    Args:
        parser: the program's parser.
        names:  the settings this program uses.
    """
    parser.add_argument("--config", metavar="FILE", help="input file with the settings")
    for name in names:
        parser.add_argument("--" + name.replace("_", "-"), dest=name, metavar="VALUE",
                            help=OPTIONS[name].help)


def ask_user(names: Sequence[str], ask: Callable[[str], str]) -> Dict[str, Any]:
    """
    Ask for every setting. Enter keeps the default, a bad answer is asked again.

    Args:
        names: the settings to ask for.
        ask:   shows a question and returns the answer (input()).
    Returns:
        The settings the user gave.
    """
    values: Dict[str, Any] = {}
    for name in names:
        if name == "text" and values.get("message"):
            continue                                   # a file was chosen, nothing to type
        default = getattr(Settings, name)
        hint = {"message": "Enter to type a message instead", "text": "",
                "drop": NO_DROPS}.get(name, default)
        while name not in values:
            answer = ask(f"{name} - {OPTIONS[name].help} [{hint}]: ").strip().strip(QUOTES)
            try:
                values[name] = parse_setting(name, answer) if answer else default
            except BadSetting as error:
                print(error)
    return values


def collect(args: argparse.Namespace, names: Sequence[str],
            ask: Callable[[str], str] = input) -> Settings:
    """
    Put the settings of this run together.

        values = the input file, if there is one
        if there is no input file and no setting on the command line:
            values = the user's answers
        a setting on the command line replaces the value from the file

    Args:
        args:  the parsed command line (from add_arguments()).
        names: the settings this program uses.
        ask:   shows a question and returns the answer; tests replace it.
    Returns:
        The settings. Whatever was not given has its default value.
    Raises:
        BadSetting: if any value is illegal.
    """
    from_command_line = {name: parse_setting(name, getattr(args, name))
                         for name in names if getattr(args, name) is not None}
    if args.config:
        values = read_input_file(args.config)
    elif from_command_line:
        values = {}
    else:
        values = ask_user(names, ask)
    return Settings(**{**values, **from_command_line})


# ======================================================================
# The message to send
# ======================================================================
def load_message(settings: Settings, config_path: Union[str, Path, None] = None) -> bytes:
    """
    Get the bytes to send: the typed text, or the content of the file.

    The file is read as raw bytes, so any file arrives exactly as it is
    (line endings, Hebrew in any encoding, even an image).

    Args:
        settings:    the settings (text or message).
        config_path: the input file, if there is one. A relative path is looked
                     for in the current folder and then next to this file.
    Returns:
        The bytes of the message.
    Raises:
        BadSetting: if there is no message, or the file cannot be read.
    """
    if settings.text is not None:
        return settings.text.encode("utf-8")
    if not settings.message:
        raise BadSetting("message: nothing to send (give a file or type a text)")
    path = Path(settings.message)
    if not path.exists() and config_path is not None:
        path = Path(config_path).parent / settings.message
    try:
        return path.read_bytes()
    except OSError as error:
        raise BadSetting(f"message: cannot read {settings.message!r}: {error}") from error
