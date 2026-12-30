# broken_client.py
"""
The client with a bug on purpose. It exists only to see that the dashboard notices.

    python broken_client.py window  --config scenarios/8_broken_window.txt
    python broken_client.py timeout --config scenarios/9_broken_timeout.txt

    window     sends one segment more than the window allows, like a programmer who
               wrote <= instead of <. The message still arrives complete, so without the
               checks of the dashboard nobody would know.
    timeout    when the timer runs out it moves on, instead of sending the lost segment
               again. The message never arrives complete.

Everything else is the real client: only its Sender is replaced.
"""
import sys
from typing import List

import client
from messages import DATA
from sender import Packet, Sender


class SendsTooMany(Sender):
    """The bug "window"."""

    @property
    def window(self) -> int:
        """One more than the smallest of the three limits."""
        return super().window + 1


class MovesOn(Sender):
    """The bug "timeout"."""

    def on_timeout(self, now: float) -> List[Packet]:
        """
        Forget the oldest segment, as if its ACK had arrived.

        Args:
            now: the current time.
        Returns:
            Nothing to send. This is the bug: it should be the lost segment.
        """
        self.timeouts += 1
        self._log("TIMEOUT", type=DATA, seq=self.base, timeout_s=self._timeout)
        return self._on_new_ack(self.base, None, now)


BUGS = {"window": SendsTooMany, "timeout": MovesOn}


def main() -> None:
    """Put the chosen bug into the client, and run it."""
    if len(sys.argv) < 2 or sys.argv[1] not in BUGS:
        sys.exit(f"usage: python broken_client.py {'|'.join(BUGS)} [options of client.py]")
    client.Sender = BUGS[sys.argv.pop(1)]
    client.main()


if __name__ == "__main__":
    main()
