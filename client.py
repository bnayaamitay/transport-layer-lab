# client.py
"""
The sending program of the reliable protocol over UDP (see protocol.md).

    python client.py --config input_config.txt              settings from an input file
    python client.py --config input_config.txt --cc compound     ... with one change
    python client.py --text "hello" --window-size 4         settings on the command line
    python client.py                                        the program asks for the settings

One run sends one message to server.py:

    handshake    SYN  ->  SYN/ACK  ->  ACK
    data         segments, a sliding window, retransmissions, congestion control
    closing      FIN  ->  FIN/ACK: did the server get exactly the same bytes?

The rules of the data part are in sender.py and congestion.py, and the emulated loss
and delay are in network.py. This file connects them to the socket and to the clock.
"""
import argparse
import hashlib
import itertools
import random
import socket
import sys
import time
from functools import partial
from typing import Any, Dict, List, Optional

from congestion import make_congestion_control
from event_log import EventLog
from messages import ACK, FIN, FIN_ACK, RST, SYN, SYN_ACK, BadMessage, Message, decode
from network import JITTER_MS, Address, DirectLink, EmulatedLink, Log, open_socket, receive
from sender import GaveUp, Packet, Sender, is_hopeless
from settings import (BadSetting, Settings, add_arguments, collect, drop_to_text,
                      load_message)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5560
CLIENT_SETTINGS = ("message", "text", "window_size", "timeout", "cc", "loss_prob", "delay_ms",
                   "seed", "drop")


class ConnectionFailed(Exception):
    """The server does not answer, or does not know our connection."""


class Client:
    """One transfer: connect, send everything, close."""

    def __init__(self, server: Address, settings: Settings, log: Log):
        """
        Args:
            server:   (IP address, port) of the server.
            settings: everything except the two message size settings, which
                      belong to the server.
            log:      called as log(event, **fields).
        """
        # A random number, so that late messages of an old run are not mixed with this one.
        # It does not come from the seed: the seed is only for the emulated network.
        self.conn = random.SystemRandom().randint(10_000, 99_999)
        self._server = server
        self._settings = settings
        self._log = partial(log, conn=self.conn)
        self._sock = open_socket()
        self._link = DirectLink(self._sock, self._log, settings.drop)

    def run(self, data: bytes) -> Dict[str, Any]:
        """
        Transfer one message.

        Args:
            data: the bytes of the message.
        Returns:
            The summary of the run. summary["ok"] is True only if the server has
            exactly the same bytes.
        Raises:
            ConnectionFailed, GaveUp: if the server is not there (any more).
        """
        self._log_start(data)
        try:
            self._connect()
            summary = self._transfer(data)
            summary["ok"] = self._finish(data, summary["segments"])
        finally:
            self._sock.close()
        result = "identical copy at the server" if summary["ok"] else "DIFFERENT content at the server"
        self._log("END", result=result, **summary)
        return summary

    def _log_start(self, data: bytes) -> None:
        """
        Write the conditions of this run in the log, and warn about a timeout that is too short.

        Args:
            data: the message.
        """
        settings = self._settings
        self._log("START", server=f"{self._server[0]}:{self._server[1]}", bytes=len(data),
                  window_size=settings.window_size, timeout=settings.timeout, cc=settings.cc,
                  loss_prob=settings.loss_prob, delay_ms=settings.delay_ms, seed=settings.seed,
                  drop=drop_to_text(settings.drop))
        if settings.timeout * 1000 <= settings.delay_ms + JITTER_MS and settings.delay_ms > 0:
            self._log("WARNING", reason="the timeout is shorter than the emulated round trip, so "
                                        "messages will be sent again for nothing")

    # ------------------------------------------------------------ handshake --
    def _connect(self) -> None:
        """SYN -> SYN/ACK -> ACK. Learns the message size and the window of the server."""
        syn_ack = self._exchange(SYN, SYN_ACK)
        self._max_msg_size, self._rwnd = syn_ack["max_msg_size"], syn_ack["rwnd"]
        self._end_handshake()
        self._log("CONNECTED", max_msg_size=self._max_msg_size, rwnd=self._rwnd)

    def _end_handshake(self) -> None:
        """Send the third message. Its ack is -1: we did not receive any DATA."""
        self._link.send(self._server, ACK, self.conn, handshake=True, ack=-1)

    def _exchange(self, msg_type: str, answer_type: str, **fields: Any) -> Message:
        """
        Send a message, and send it again on every timeout, until it is answered.

            for attempt = 1, 2, 3, ...
                send the message
                until the timeout: the right answer arrived? return it
                too many attempts: give up

        Args:
            msg_type:    SYN or FIN.
            answer_type: SYN_ACK or FIN_ACK.
            fields:      the header fields of the message.
        Returns:
            The answer.
        Raises:
            ConnectionFailed: if there is no answer after many attempts.
        """
        started = time.monotonic()
        for attempt in itertools.count(1):
            self._link.send(self._server, msg_type, self.conn, attempt=attempt, **fields)
            deadline = time.monotonic() + self._settings.timeout
            while (message := self._receive(deadline)) is not None:
                self._log("RECEIVED", type=message.type, **message.fields)
                if message.type == answer_type:
                    return message
            self._log("TIMEOUT", type=msg_type, timeout_s=self._settings.timeout)
            if is_hopeless(attempt, time.monotonic() - started):
                raise ConnectionFailed(f"the server does not answer ({msg_type} was sent {attempt} times)")

    def _receive(self, deadline: float) -> Optional[Message]:
        """
        Wait for a message of this connection.

            not a legal message, or of another connection: ignore it, keep waiting
            RST: the server does not know us, so there is nothing to wait for
            anything else: return it

        Args:
            deadline: until when to wait (time.monotonic()).
        Returns:
            The message, or None if nothing arrived in time.
        Raises:
            ConnectionFailed: if the server answered RST.
        """
        while (arrived := receive(self._sock, deadline - time.monotonic())) is not None:
            datagram, address = arrived
            try:
                message = decode(datagram)
            except BadMessage as error:
                self._log("IGNORED", reason=str(error))
                continue
            if address != self._server or message.conn != self.conn:
                self._log("IGNORED", reason=f"{message.type} of another connection")
            elif message.type == RST:
                raise ConnectionFailed(f"the server refused the message: {message['reason']}")
            else:
                return message
        return None

    # ----------------------------------------------------------------- data --
    def _transfer(self, data: bytes) -> Dict[str, Any]:
        """
        Send all the data and wait until the last segment is acknowledged.

            the congestion control starts, with the smaller of window_size and rwnd as its limit
            the sender decides what to send, and the emulated network delivers it
            run the main loop (_send_until_done)
            count the results

        Args:
            data: the message.
        Returns:
            The numbers of this run. The time is from the first DATA to the last ACK.
        """
        settings = self._settings
        control = make_congestion_control(settings.cc, min(settings.window_size, self._rwnd),
                                          partial(self._log, "WINDOW"))
        self._log("WINDOW", old=control.total(), new=control.total(), cause="start",
                  **control.details())
        sender = Sender(data, settings.window_size, settings.timeout, control, self._max_msg_size,
                        self._rwnd, self._log)
        network = EmulatedLink(self._sock, self._server, self.conn, settings.loss_prob,
                               settings.delay_ms, settings.seed, settings.drop, self._log)
        started = time.monotonic()
        try:
            self._send_until_done(sender, network)
            seconds = time.monotonic() - started
        finally:
            network.close()
        return {"bytes": len(data), "segments": sender.next_seq, "seconds": round(seconds, 3),
                "throughput_kbps": round(len(data) * 8 / 1000 / seconds, 1) if data else 0.0,
                "retransmissions": sender.retransmissions, "timeouts": sender.timeouts,
                "dropped": network.dropped}

    def _send_until_done(self, sender: Sender, network: EmulatedLink) -> None:
        """
        The main loop.

            until every segment is acknowledged:
                send new segments, as many as the window allows
                wait for a message, but only until the timer runs out
                ACK        move the window, maybe send a lost segment again
                nothing    timeout: send the oldest segment again
                SYN/ACK    the server did not get our ACK: send it again

        Args:
            sender:  decides what to send.
            network: sends it.
        """
        def transmit(packets: List[Packet]) -> None:
            """
            Put packets on the network.

            Args:
                packets: what the sender decided to send now.
            """
            for packet in packets:
                network.send(packet)

        while not sender.done:
            transmit(sender.new_packets(time.monotonic()))
            message = self._receive(sender.timer_ends)
            now = time.monotonic()
            if message is None:
                transmit(sender.on_timeout(now))
            elif message.type == ACK:
                transmit(sender.on_ack(message["ack"], now, message.get("max_msg_size")))
            else:
                self._log("RECEIVED", type=message.type, **message.fields)
                if message.type == SYN_ACK:
                    self._end_handshake()

    # -------------------------------------------------------------- closing --
    def _finish(self, data: bytes, segments: int) -> bool:
        """
        Tell the server that this was everything, and compare the content.

        Args:
            data:     the message.
            segments: how many segments it was cut into.
        Returns:
            True if the server has exactly the same bytes.
        """
        digest = hashlib.sha256(data).hexdigest()
        answer = self._exchange(FIN, FIN_ACK, segments=segments, bytes=len(data), sha256=digest)
        return answer["ok"] and answer["sha256"] == digest


# ======================================================================
# Command line
# ======================================================================
def _read_command_line() -> argparse.Namespace:
    """
    Define the options of the program and read them.

    Returns:
        host, port, log, quiet and config, and one value per setting of the client
        (None = it was not given).
    """
    parser = argparse.ArgumentParser(description="Sends a message over the reliable UDP protocol.")
    parser.add_argument("--host", default=DEFAULT_HOST, help="address of the server [%(default)s]")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="its UDP port [%(default)s]")
    parser.add_argument("--log", default=time.strftime("logs/client_%Y%m%d_%H%M%S.jsonl"),
                        metavar="FILE", help="log file [logs/client_<time>.jsonl]")
    parser.add_argument("--quiet", action="store_true", help="print only the beginning and the end")
    add_arguments(parser, CLIENT_SETTINGS)
    return parser.parse_args()


def main() -> None:
    """
    Read the settings and send one message.

    The program ends with code 0 if the server has exactly the same bytes, and with 1
    if it does not, or if the transfer failed.
    """
    args = _read_command_line()
    try:
        settings = collect(args, CLIENT_SETTINGS)
        data = load_message(settings, args.config)
        server = (socket.gethostbyname(args.host), args.port)
    except BadSetting as error:
        sys.exit(f"[client] {error}")
    except OSError as error:
        sys.exit(f"[client] cannot find the host {args.host!r}: {error}")

    with EventLog("client", args.log, args.quiet) as log:
        try:
            summary = Client(server, settings, log).run(data)
        except (ConnectionFailed, GaveUp) as error:
            log("ERROR", reason=str(error))
            sys.exit(1)
        except KeyboardInterrupt:
            log("ERROR", reason="stopped by the user")
            sys.exit(1)
    sys.exit(0 if summary["ok"] else 1)


if __name__ == "__main__":
    main()
