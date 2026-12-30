# tests/test_messages.py
"""
Tests for messages.py: the format of the messages the client and the server
exchange (one JSON header line, then the raw payload of a DATA message).

Run (from the project root):
    python -m pytest tests/
"""
import json

import pytest

import messages
from messages import ACK, DATA, FIN, FIN_ACK, RST, SYN, SYN_ACK, BadMessage


# ------------------------------------------------------- encode and decode ---
def test_data_message_keeps_every_possible_byte():
    payload = bytes(range(256)) * 2           # includes "\n", quotes and non-UTF-8 bytes
    message = messages.decode(messages.encode(DATA, 7, payload, seq=3, attempt=1))
    assert message.type == DATA and message.conn == 7
    assert message["seq"] == 3 and message["attempt"] == 1
    assert message["len"] == 512
    assert message.payload == payload


def test_header_is_one_readable_json_line_and_the_payload_follows_it():
    datagram = messages.encode(DATA, 7, b"hello", seq=0, attempt=1)
    header, payload = datagram.split(b"\n", 1)
    assert json.loads(header) == {"type": "DATA", "conn": 7, "seq": 0, "attempt": 1, "len": 5}
    assert payload == b"hello"


def test_a_message_without_payload_ends_with_the_newline():
    datagram = messages.encode(SYN, 7)
    assert datagram == b'{"type": "SYN", "conn": 7}\n'


@pytest.mark.parametrize("msg_type, fields", [
    (SYN, {}),
    (SYN_ACK, {"max_msg_size": 400, "rwnd": 64}),
    (ACK, {"ack": -1}),
    (ACK, {"ack": 5, "max_msg_size": 200, "rwnd": 64}),
    (FIN, {"segments": 4, "bytes": 80, "sha256": "ab" * 32}),
    (FIN_ACK, {"ok": True, "bytes": 80, "sha256": "ab" * 32}),
    (RST, {"reason": "unknown connection"}),
])
def test_every_message_type_survives_a_round_trip(msg_type, fields):
    message = messages.decode(messages.encode(msg_type, 99, **fields))
    assert (message.type, message.conn, message.payload) == (msg_type, 99, b"")
    assert {name: message[name] for name in fields} == fields


def test_a_field_that_was_not_sent_reads_as_none():
    message = messages.decode(messages.encode(ACK, 7, ack=2))
    assert message.get("max_msg_size") is None


@pytest.mark.parametrize("part", [1, 2, 3])
def test_parts_of_a_split_segment_are_numbered_from_1(part):
    message = messages.decode(messages.encode(DATA, 7, b"abc", seq=5, attempt=2, part=part, parts=3))
    assert (message["part"], message["parts"]) == (part, 3)


# --------------------------------------------------------- broken messages ---
@pytest.mark.parametrize("datagram, reason", [
    (b"", "newline"),
    (b'{"type": "SYN", "conn": 7}', "newline"),                       # header was cut
    (b"\xff\xfe\n", "JSON"),
    (b"not json\n", "JSON"),
    (b"[1, 2]\n", "JSON object"),
    (b'{"conn": 7}\n', "type"),
    (b'{"type": "HELLO", "conn": 7}\n', "type"),
    (b'{"type": ["SYN"], "conn": 7}\n', "type"),
    (b'{"type": "SYN"}\n', "conn"),
    (b'{"type": "ACK", "conn": 7}\n', "ack"),
    (b'{"type": "ACK", "conn": 7, "ack": "5"}\n', "ack"),
    (b'{"type": "ACK", "conn": 7, "ack": true}\n', "ack"),            # True is an int in Python
    (b'{"type": "ACK", "conn": 7, "ack": -2}\n', "ack"),
    (b'{"type": "ACK", "conn": 7, "ack": 1, "max_msg_size": 0}\n', "max_msg_size"),
    (b'{"type": "DATA", "conn": 7, "seq": -1, "attempt": 1, "len": 0}\n', "seq"),
    (b'{"type": "DATA", "conn": 7, "seq": 0, "attempt": 0, "len": 0}\n', "attempt"),
    (b'{"type": "DATA", "conn": 7, "seq": 0, "attempt": 1, "len": 9}\nshort', "len"),
    (b'{"type": "DATA", "conn": 7, "seq": 0, "attempt": 1, "len": 1, "part": 3, "parts": 2}\nx', "part"),
    (b'{"type": "DATA", "conn": 7, "seq": 0, "attempt": 1, "len": 1, "part": 1}\nx', "part"),
    (b'{"type": "FIN/ACK", "conn": 7, "ok": 1, "bytes": 3, "sha256": "ab"}\n', "ok"),
    (b'{"type": "SYN", "conn": 7}\nextra', "payload"),
])
def test_broken_messages_are_refused_with_a_reason(datagram, reason):
    with pytest.raises(BadMessage, match=reason):
        messages.decode(datagram)
