# messages.py
"""
The message format, shared by the client and the server (see protocol.md).

One UDP datagram carries exactly ONE message:

    the header:   one JSON object on one line, UTF-8, ending with "\\n"
    the payload:  raw bytes right after the "\\n" (only in DATA messages)

UDP keeps the borders between messages, so unlike TCP there is no framing
problem: one sendto() on one side is one recvfrom() on the other side.

The payload is not part of the JSON on purpose. A segment is cut at an exact
number of bytes, so it can end in the middle of a multi-byte character (every
Hebrew letter is two bytes in UTF-8), and half a character cannot be written
inside a JSON string.

Keeping ONE copy of this code for both programs means they can never disagree
about the format.
"""
import json
from dataclasses import dataclass, field
from typing import Any, Dict

SYN = "SYN"
SYN_ACK = "SYN/ACK"
ACK = "ACK"
DATA = "DATA"
FIN = "FIN"
FIN_ACK = "FIN/ACK"
RST = "RST"

# The fields every message type must have, besides "type" and "conn".
REQUIRED_FIELDS = {
    SYN: (),
    SYN_ACK: ("max_msg_size", "rwnd"),
    ACK: ("ack",),
    DATA: ("seq", "attempt", "len"),
    FIN: ("segments", "bytes", "sha256"),
    FIN_ACK: ("ok", "bytes", "sha256"),
    RST: ("reason",),
}

# The smallest legal value of every whole-number field.
SMALLEST_VALUE = {
    "conn": 1,
    "ack": -1,             # -1 = no DATA message has arrived yet
    "max_msg_size": 1,
    "rwnd": 1,
    "seq": 0,
    "attempt": 1,          # 1 = first transmission, 2 = first retransmission, ...
    "len": 0,
    "part": 1,             # part 1, part 2, ... of a segment that was split
    "parts": 2,
    "segments": 0,
    "bytes": 0,
}
TEXT_FIELDS = ("sha256", "reason")


class BadMessage(ValueError):
    """The datagram is not a legal message of our protocol."""


@dataclass
class Message:
    """One decoded message."""
    type: str
    conn: int
    fields: Dict[str, Any] = field(default_factory=dict)    # the other header fields
    payload: bytes = b""

    def __getitem__(self, name: str) -> Any:
        """
        Read a header field that must be there.

        Args:
            name: the field, e.g. message["seq"].
        Returns:
            Its value.
        Raises:
            KeyError: if the message does not have it.
        """
        return self.fields[name]

    def get(self, name: str) -> Any:
        """
        Read a header field that may be missing.

        Args:
            name: the field, e.g. message.get("part").
        Returns:
            Its value, or None if the message does not have it.
        """
        return self.fields.get(name)


def encode(msg_type: str, conn: int, payload: bytes = b"", **fields: Any) -> bytes:
    """
    Build the bytes of one message.

    Args:
        msg_type: SYN, SYN_ACK, ACK, DATA, FIN, FIN_ACK or RST.
        conn:     the connection number.
        payload:  the bytes a DATA message carries.
        fields:   the other header fields, e.g. seq=3. "len" is added to DATA here.
    Returns:
        The datagram to send.
    """
    header = {"type": msg_type, "conn": conn, **fields}
    if msg_type == DATA:
        header["len"] = len(payload)
    return json.dumps(header).encode("utf-8") + b"\n" + payload


def decode(datagram: bytes) -> Message:
    """
    Read one message and check it.

    The check matters because anyone can send anything to a UDP port. Without
    it a missing field or a text where a number is expected would crash the
    program in the middle of a transfer.

        split the datagram at the first "\\n": the header, and the payload after it
        the header must be a JSON object with a known type
        its fields must be there, with legal values
        the payload must fit the header

    Args:
        datagram: the bytes returned by recvfrom().
    Returns:
        The message.
    Raises:
        BadMessage: with the reason, if this is not a legal message.
    """
    header_line, newline, payload = datagram.partition(b"\n")
    if not newline:
        raise BadMessage("the header does not end with a newline")
    try:
        header = json.loads(header_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise BadMessage(f"the header is not valid JSON: {error}") from error
    if not isinstance(header, dict):
        raise BadMessage("the header is not a JSON object")

    msg_type = header.pop("type", None)
    if not isinstance(msg_type, str) or msg_type not in REQUIRED_FIELDS:
        raise BadMessage(f"unknown message type {msg_type!r}")
    _check_fields(msg_type, header)
    _check_payload(msg_type, header, payload)
    return Message(msg_type, header.pop("conn"), header, payload)


def _check_fields(msg_type: str, header: Dict[str, Any]) -> None:
    """
    Check that no field is missing and that every known field has a legal value.

    Args:
        msg_type: the message type.
        header:   the header without "type".
    Raises:
        BadMessage: naming the first field that is wrong.
    """
    for name in ("conn", *REQUIRED_FIELDS[msg_type]):
        if name not in header:
            raise BadMessage(f"{msg_type} without the field {name!r}")
    for name, value in header.items():
        if name in SMALLEST_VALUE:
            # bool is a kind of int in Python, so `true` has to be refused by name
            is_number = isinstance(value, int) and not isinstance(value, bool)
            if not is_number or value < SMALLEST_VALUE[name]:
                raise BadMessage(f"illegal value {value!r} in the field {name!r}")
        elif name in TEXT_FIELDS and not isinstance(value, str):
            raise BadMessage(f"the field {name!r} must be a text")
        elif name == "ok" and not isinstance(value, bool):
            raise BadMessage("the field 'ok' must be true or false")


def _check_payload(msg_type: str, header: Dict[str, Any], payload: bytes) -> None:
    """
    Check that the payload fits the header.

    Args:
        msg_type: the message type.
        header:   the header without "type", with legal values.
        payload:  the bytes after the header line.
    Raises:
        BadMessage: if the payload is cut, too long, or should not be there.
    """
    if msg_type != DATA:
        if payload:
            raise BadMessage(f"{msg_type} must not carry a payload")
        return
    if header["len"] != len(payload):
        raise BadMessage(f"len is {header['len']} but the payload has {len(payload)} bytes")
    if ("part" in header) != ("parts" in header):
        raise BadMessage("part and parts must come together")
    if "part" in header and header["part"] > header["parts"]:
        raise BadMessage(f"part {header['part']} of only {header['parts']} parts")
