# tests/test_receiver.py
"""Tests for receiver.py: ACK numbers, reassembly and Dynamic Message Size. No sockets."""
import random

from receiver import (AFTER_GAP, DUPLICATE, IN_ORDER, NO_ROOM, PART, RECEIVE_WINDOW, TOO_BIG,
                      Receiver)


# ------------------------------------------------------------------- ACKs ----
def test_nothing_arrived_yet():
    assert Receiver(400).ack == -1


def test_ack_stays_before_a_gap_and_jumps_when_it_is_filled():
    receiver = Receiver(400)
    assert (receiver.on_data(0, b"M0 "), receiver.ack) == (IN_ORDER, 0)
    assert (receiver.on_data(2, b"M2 "), receiver.ack) == (AFTER_GAP, 0)      # M1 is missing
    assert (receiver.on_data(3, b"M3"), receiver.ack) == (AFTER_GAP, 0)
    assert (receiver.on_data(1, b"M1 "), receiver.ack) == (IN_ORDER, 3)       # M2 and M3 were kept
    assert receiver.data == b"M0 M1 M2 M3"


def test_two_gaps_are_closed_one_at_a_time():
    receiver = Receiver(400)
    for seq in (0, 2, 4):
        receiver.on_data(seq, b"%d" % seq)
    receiver.on_data(1, b"1")
    assert receiver.ack == 2
    receiver.on_data(3, b"3")
    assert receiver.ack == 4
    assert receiver.data == b"01234"


def test_duplicates_are_recognised_and_not_stored_twice():
    receiver = Receiver(400)
    receiver.on_data(0, b"a")
    assert receiver.on_data(0, b"a") == DUPLICATE            # already delivered
    receiver.on_data(2, b"c")
    assert receiver.on_data(2, b"c") == DUPLICATE            # still waiting for M1
    receiver.on_data(1, b"b")
    assert receiver.data == b"abc"


def test_a_segment_beyond_the_receive_window_is_refused():
    receiver = Receiver(400)
    assert receiver.on_data(RECEIVE_WINDOW, b"x") == NO_ROOM
    assert receiver.on_data(RECEIVE_WINDOW - 1, b"x") == AFTER_GAP
    receiver.on_data(0, b"x")
    assert receiver.on_data(RECEIVE_WINDOW, b"x") == AFTER_GAP       # the window moved by one


def test_a_segment_larger_than_the_announced_size_is_refused():
    receiver = Receiver(20)
    assert receiver.on_data(0, b"x" * 21) == TOO_BIG
    assert receiver.ack == -1
    assert receiver.on_data(0, b"x" * 20) == IN_ORDER


def test_any_arrival_order_gives_the_same_bytes():
    segments = [bytes([number]) * (number % 5) for number in range(60)]
    for seed in range(20):
        order = list(range(60)) * 2                  # everything arrives twice
        random.Random(seed).shuffle(order)
        receiver = Receiver(400)
        for seq in order:
            receiver.on_data(seq, segments[seq])
        assert receiver.ack == 59
        assert receiver.data == b"".join(segments)


# ------------------------------------------------- a segment in several parts
def test_parts_are_joined_before_the_segment_counts_as_received():
    receiver = Receiver(400)
    receiver.on_data(0, b"start ")
    assert (receiver.on_data(1, b"wor", part=2, parts=3), receiver.ack) == (PART, 0)
    assert (receiver.on_data(1, b"hello ", part=1, parts=3), receiver.ack) == (PART, 0)
    assert receiver.on_data(1, b"wor", part=2, parts=3) == DUPLICATE
    assert (receiver.on_data(1, b"ld", part=3, parts=3), receiver.ack) == (IN_ORDER, 1)
    assert receiver.data == b"start hello world"


def test_a_segment_that_was_split_again_differently():
    receiver = Receiver(400)
    receiver.on_data(0, b"abcd", attempt=2, part=1, parts=2)       # the other half was lost
    receiver.on_data(0, b"ef", attempt=3, part=3, parts=4)         # the size changed: 4 parts now
    receiver.on_data(0, b"gh", attempt=3, part=4, parts=4)
    receiver.on_data(0, b"ab", attempt=3, part=1, parts=4)
    assert receiver.ack == -1
    receiver.on_data(0, b"cd", attempt=3, part=2, parts=4)
    assert (receiver.ack, receiver.data) == (0, b"abcdefgh")


def test_parts_of_two_attempts_are_never_mixed():
    """The size changed from 5 to 4, and the segment has two parts with both of them."""
    receiver = Receiver(400)
    receiver.on_data(0, b"abcde", attempt=2, part=1, parts=2)      # "fgh" was lost
    receiver.on_data(0, b"abcd", attempt=3, part=1, parts=2)
    receiver.on_data(0, b"efgh", attempt=3, part=2, parts=2)
    assert (receiver.ack, receiver.data) == (0, b"abcdefgh")


def test_a_late_part_of_an_old_attempt_does_no_harm():
    receiver = Receiver(400)
    receiver.on_data(0, b"abcd", attempt=3, part=1, parts=2)
    receiver.on_data(0, b"fgh", attempt=2, part=2, parts=2)
    receiver.on_data(0, b"efgh", attempt=3, part=2, parts=2)
    assert (receiver.ack, receiver.data) == (0, b"abcdefgh")


def test_a_whole_copy_replaces_parts_that_are_waiting():
    receiver = Receiver(400)
    receiver.on_data(0, b"ab", part=1, parts=2)
    assert receiver.on_data(0, b"abcd") == IN_ORDER
    assert receiver.data == b"abcd"


# --------------------------------------------------- Dynamic Message Size ----
def test_the_size_is_fixed_when_dynamic_is_off():
    receiver = Receiver(400, dynamic=False)
    for seq in [*range(50), 60, 61]:
        receiver.on_data(seq, b"x")
    assert receiver.max_msg_size == 400


def test_the_size_grows_while_everything_arrives_in_order():
    receiver = Receiver(400, dynamic=True)
    for seq in range(7):
        receiver.on_data(seq, b"x")
    assert receiver.max_msg_size == 400
    receiver.on_data(7, b"x")                                # 8 in a row
    assert receiver.max_msg_size == 500
    for seq in range(8, 100):
        receiver.on_data(seq, b"x")
    assert receiver.max_msg_size == 800                      # never above twice the start


def test_a_gap_halves_the_size_once():
    receiver = Receiver(400, dynamic=True)
    receiver.on_data(0, b"x")
    receiver.on_data(2, b"x")
    assert receiver.max_msg_size == 200
    receiver.on_data(3, b"x")                                # the same gap
    assert receiver.max_msg_size == 200
    receiver.on_data(1, b"x")
    receiver.on_data(5, b"x")                                # a new gap
    assert receiver.max_msg_size == 100
    receiver.on_data(4, b"x")
    receiver.on_data(7, b"x")
    assert receiver.max_msg_size == 100                      # never below a quarter of the start


def test_segments_cut_before_the_size_went_down_are_still_accepted():
    receiver = Receiver(400, dynamic=True)
    receiver.on_data(0, b"x" * 400)
    receiver.on_data(2, b"x" * 400)
    assert receiver.max_msg_size == 200
    assert receiver.on_data(3, b"x" * 400) == AFTER_GAP      # was already on its way


def test_dynamic_size_of_one_byte_stays_legal():
    receiver = Receiver(1, dynamic=True)
    receiver.on_data(0, b"x")
    receiver.on_data(2, b"x")
    assert receiver.max_msg_size == 1
