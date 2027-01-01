# server.py
"""
The receiving program of the reliable protocol over UDP (see protocol.md).

    python server.py --config input_config.txt       settings from an input file
    python server.py --maximum-msg-size 400          settings on the command line
    python server.py                                 the program asks for the settings

It waits for clients, puts every message back together, and saves it in the folder
received/ after checking that it is identical to what the client sent. It can talk to
several clients at the same time. Ctrl+C stops it.

Main parts:
    Session            what the server remembers about one connection
    Server.serve()     the loop: wait for a datagram, handle it, check the timers
    Server.handle()    one datagram: find its connection and react to its type
"""
import argparse
import hashlib
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from event_log import EventLog
from messages import ACK, DATA, FIN, FIN_ACK, RST, SYN, SYN_ACK, BadMessage, Message, decode
from network import Address, DirectLink, Log, open_socket, receive
from receiver import RECEIVE_WINDOW, Receiver
from sender import is_hopeless
from settings import BadSetting, Settings, add_arguments, collect, drop_to_text

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5560
SERVER_SETTINGS = ("maximum_msg_size", "dynamic_message_size", "timeout", "drop")

FORGET_AFTER = 300.0        # seconds without a word from a client
LONGEST_WAIT = 0.5          # seconds; the loop also has to look at the timers
PREVIEW = 60                # characters of the message shown at the end


@dataclass
class Session:
    """What the server remembers about one connection."""
    address: Address
    conn: int
    receiver: Receiver
    started_at: float
    last_heard: float
    connected: bool = False                     # did the handshake end?
    syn_acks: int = 0                           # how many SYN/ACK were sent
    syn_ack_at: float = 0.0                     # when the last one was sent
    result: Optional[Dict[str, Any]] = None     # the fields of FIN/ACK, after the end


class Server:
    """Receives messages from any number of clients over one UDP socket."""

    def __init__(self, address: Address, settings: Settings, folder: Path, log: Log):
        """
        Args:
            address:  (host, port) to listen on. Port 0 = any free port.
            settings: maximum_msg_size, dynamic_message_size, timeout and drop are used.
            folder:   where complete messages are saved.
            log:      called as log(event, **fields).
        Raises:
            OSError: if the address cannot be used, e.g. the port is taken.
        """
        self._settings = settings
        self._folder = Path(folder)
        self._log = log
        self._sock = open_socket()
        self._sock.bind(address)
        self.address: Address = self._sock.getsockname()
        self._link = DirectLink(self._sock, log, settings.drop)
        self._sessions: Dict[Tuple[Address, int], Session] = {}
        self._stopped = False

    # ------------------------------------------------------------- the loop --
    def serve(self) -> None:
        """Handle datagrams until stop() is called."""
        try:
            while not self._stopped:
                arrived = receive(self._sock, self._time_to_next_timer())
                if arrived is not None:
                    self.handle(*arrived)
                self._check_timers()
        finally:
            self._sock.close()

    def stop(self) -> None:
        """Make serve() return. Can be called from another thread."""
        self._stopped = True

    def _time_to_next_timer(self) -> float:
        """
        How long the loop may wait: until the next SYN/ACK has to be sent again.

        Returns:
            Seconds, from 0 to LONGEST_WAIT.
        """
        now = time.monotonic()
        waits = [session.syn_ack_at + self._settings.timeout - now
                 for session in self._sessions.values() if not session.connected]
        return max(min([LONGEST_WAIT, *waits]), 0.0)

    def _check_timers(self) -> None:
        """
        Send SYN/ACK again where the ACK did not come in time, and forget
        connections that are not active any more.

            for every connection:
                the handshake is not complete, and its timer ran out:
                    SYN/ACK was sent too many times: forget the connection
                    otherwise: send it again
                otherwise, nothing was heard for FORGET_AFTER seconds: forget the connection
        """
        now = time.monotonic()
        for key, session in list(self._sessions.items()):
            if not session.connected and now - session.syn_ack_at >= self._settings.timeout:
                self._log("TIMEOUT", type=SYN_ACK, conn=session.conn,
                          timeout_s=self._settings.timeout)
                if is_hopeless(session.syn_acks, now - session.started_at):
                    self._log("ERROR", conn=session.conn,
                              reason="the client disappeared during the handshake")
                    del self._sessions[key]
                else:
                    self._send_syn_ack(session)
            elif now - session.last_heard > FORGET_AFTER:
                del self._sessions[key]

    # --------------------------------------------------------- one datagram --
    def handle(self, datagram: bytes, address: Address) -> None:
        """
        React to one datagram.

            not a legal message      ignore it
            SYN                      open a connection, answer SYN/ACK
            unknown connection       answer RST, so the client stops waiting
            ACK                      the handshake is complete
            DATA                     keep it, answer ACK
            FIN                      check the whole message, answer FIN/ACK

        Args:
            datagram: the bytes that arrived.
            address:  who sent them.
        """
        try:
            message = decode(datagram)
        except BadMessage as error:
            self._log("IGNORED", client=_address_text(address), reason=str(error))
            return
        if message.type == SYN:
            self._on_syn(message, address)
            return
        session = self._sessions.get((address, message.conn))
        if session is None:
            if message.type != RST:
                self._link.send(address, RST, message.conn, reason="unknown connection")
            return
        session.last_heard = time.monotonic()
        if message.type == ACK:
            self._log("RECEIVED", type=ACK, conn=session.conn, ack=message["ack"])
            self._connected(session, completed_by=ACK)
        elif message.type == DATA:
            self._on_data(session, message)
        elif message.type == FIN:
            self._on_fin(session, message)
        else:
            self._log("IGNORED", conn=session.conn, reason=f"{message.type} is not for a server")

    # ------------------------------------------------------------ handshake --
    def _on_syn(self, message: Message, address: Address) -> None:
        """
        Open a connection. A SYN that comes again means that our SYN/ACK was
        lost, so the same connection answers it again.

        Args:
            message: the SYN.
            address: the client.
        """
        self._log("RECEIVED", type=SYN, conn=message.conn, client=_address_text(address),
                  attempt=message.get("attempt") or 1)
        key = (address, message.conn)
        now = time.monotonic()
        if key not in self._sessions:
            receiver = Receiver(self._settings.maximum_msg_size, self._settings.dynamic_message_size)
            self._sessions[key] = Session(address, message.conn, receiver, now, now)
        self._send_syn_ack(self._sessions[key])

    def _send_syn_ack(self, session: Session) -> None:
        """
        Send SYN/ACK with the size and the window we accept, and restart its timer.

        Args:
            session: the connection.
        """
        session.syn_acks += 1
        session.syn_ack_at = time.monotonic()
        self._link.send(session.address, SYN_ACK, session.conn, attempt=session.syn_acks,
                        max_msg_size=session.receiver.max_msg_size, rwnd=RECEIVE_WINDOW)

    def _connected(self, session: Session, completed_by: str) -> None:
        """
        The handshake is complete.

        Args:
            session:      the connection.
            completed_by: the message that completed it. Usually ACK. If that ACK was
                          lost, the first DATA (or FIN) does the same job: the client
                          sends it only after it got our SYN/ACK.
        """
        if not session.connected:
            session.connected = True
            self._log("CONNECTED", conn=session.conn, client=_address_text(session.address),
                      by=completed_by)

    # ------------------------------------------------------------------ DATA --
    def _on_data(self, session: Session, message: Message) -> None:
        """
        Keep a DATA message and acknowledge it immediately, whatever its status:
        for a duplicate too, because the ACK of the first copy may have been lost.

            DATA also proves that the client got our SYN/ACK
            give the message to the receiver, which works out the ACK number
            send the ACK (with the message size, if the size is dynamic)

        Args:
            session: the connection.
            message: the DATA message.
        """
        self._connected(session, completed_by=DATA)
        receiver = session.receiver
        old_size = receiver.max_msg_size
        status = receiver.on_data(message["seq"], message.payload, message["attempt"],
                                  message.get("part"), message.get("parts"))
        self._log("RECEIVED", type=DATA, conn=session.conn, **message.fields, status=status)
        update = {}
        if self._settings.dynamic_message_size:
            update["max_msg_size"] = receiver.max_msg_size
            if receiver.max_msg_size != old_size:
                self._log("MAX_MSG_SIZE", conn=session.conn, old=old_size,
                          new=receiver.max_msg_size, ack=receiver.ack)
        self._link.send(session.address, ACK, session.conn, ack=receiver.ack, **update)

    # ------------------------------------------------------------------- FIN --
    def _on_fin(self, session: Session, message: Message) -> None:
        """
        The client sent everything: compare what we have with what it sent.

        The number of segments alone proves nothing about the content, so the
        SHA-256 of all the bytes is compared too.

            this FIN came before: send the same answer again
            compare the number of segments, the number of bytes and the SHA-256
            all three are equal: save the message
            answer FIN/ACK with the result

        Args:
            session: the connection.
            message: the FIN, with the number of segments and bytes and the SHA-256.
        """
        self._connected(session, completed_by=FIN)
        self._log("RECEIVED", type=FIN, conn=session.conn, **message.fields)
        if session.result is not None:
            self._link.send(session.address, FIN_ACK, session.conn, **session.result)
            return
        data = bytes(session.receiver.data)
        digest = hashlib.sha256(data).hexdigest()
        identical = (session.receiver.ack + 1, len(data), digest) == (
            message["segments"], message["bytes"], message["sha256"])
        session.result = {"ok": identical, "bytes": len(data), "sha256": digest}
        saved_to = self._save(session, data) if identical else None
        self._link.send(session.address, FIN_ACK, session.conn, **session.result)
        self._log("END", conn=session.conn, **session.result, saved_to=saved_to,
                  preview=_preview(data))

    def _save(self, session: Session, data: bytes) -> Optional[str]:
        """
        Write a complete message to the output folder.

        Args:
            session: the connection.
            data:    the message.
        Returns:
            The path of the file, or None if it could not be written.
        """
        path = self._folder / f"message_{session.conn}.txt"
        try:
            self._folder.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        except OSError as error:
            self._log("ERROR", conn=session.conn, reason=f"cannot save the message: {error}")
            return None
        return path.as_posix()


def _address_text(address: Address) -> str:
    """
    Write an address as text.

    Args:
        address: (IP address, port).
    Returns:
        For example "127.0.0.1:5560".
    """
    return f"{address[0]}:{address[1]}"


def _preview(data: bytes) -> str:
    """
    The beginning of a message, for the log.

    Args:
        data: the message.
    Returns:
        Up to PREVIEW characters on one line, or "(not text)".
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return "(not text)"
    first_line = " ".join(text[:PREVIEW * 2].split())
    return first_line if len(text) <= PREVIEW else first_line[:PREVIEW] + "..."


# ======================================================================
# Command line
# ======================================================================
def _read_command_line() -> argparse.Namespace:
    """
    Define the options of the program and read them.

    Returns:
        host, port, output, log, quiet and config, and one value per setting of the
        server (None = it was not given).
    """
    parser = argparse.ArgumentParser(description="Receives messages over the reliable UDP protocol.")
    parser.add_argument("--host", default=DEFAULT_HOST, help="address to listen on [%(default)s]")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="UDP port [%(default)s]")
    parser.add_argument("--output", default="received", metavar="FOLDER",
                        help="where to save the messages [%(default)s]")
    parser.add_argument("--log", default=time.strftime("logs/server_%Y%m%d_%H%M%S.jsonl"),
                        metavar="FILE", help="log file [logs/server_<time>.jsonl]")
    parser.add_argument("--quiet", action="store_true", help="print only the beginning and the end")
    add_arguments(parser, SERVER_SETTINGS)
    return parser.parse_args()


def main() -> None:
    """Read the settings and serve until Ctrl+C."""
    args = _read_command_line()
    try:
        settings = collect(args, SERVER_SETTINGS)
    except BadSetting as error:
        sys.exit(f"[server] {error}")

    with EventLog("server", args.log, args.quiet, show_conn=True) as log:
        try:
            server = Server((args.host, args.port), settings, Path(args.output), log)
        except (OSError, OverflowError) as error:
            sys.exit(f"[server] cannot listen on {args.host}:{args.port}: {error}")
        log("START", listening_on=_address_text(server.address),
            maximum_msg_size=settings.maximum_msg_size,
            dynamic_message_size=settings.dynamic_message_size, timeout=settings.timeout,
            drop=drop_to_text(settings.drop), log=args.log)
        try:
            server.serve()
        except KeyboardInterrupt:
            print("\n[server] stopped")


if __name__ == "__main__":
    main()
