# record.py
"""
Runs the scenarios and records them with Wireshark's dumpcap.

    python record.py                          all the scenarios
    python record.py 3_cubic 4_compound       only these

For every input file scenarios/<name>.txt:

    1. start dumpcap on the loopback interface (only the UDP port of the server)
    2. start server.py, and then client.py, both with this input file
    3. stop them, and compare the message that the server saved with the source

The results are in the folder captures/:

    <name>.pcapng          what really crossed the network
    <name>_client.jsonl    the log of the client: also what was dropped, and the window
    <name>_server.jsonl    the log of the server

The scenarios in BROKEN run a client with a bug on purpose (broken_client.py). They are
recorded to see that the dashboard notices the bug.
"""
import argparse
import json
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import List

from settings import Settings, load_message, read_input_file

ROOT = Path(__file__).resolve().parent
SCENARIOS = ROOT / "scenarios"
CAPTURES = ROOT / "captures"
PORT = 5560
WINDOWS = sys.platform == "win32"
LOOPBACK = r"\Device\NPF_Loopback" if WINDOWS else ("lo0" if sys.platform == "darwin" else "lo")
STARTUP = 1.5               # seconds that dumpcap and the server get to start

BROKEN = {"8_broken_window": "window", "9_broken_timeout": "timeout"}     # scenario -> its bug


def find_dumpcap() -> str:
    """
    Find dumpcap, the program that captures for Wireshark.

    Returns:
        Its path.
    Raises:
        SystemExit: if Wireshark is not installed.
    """
    path = shutil.which("dumpcap") or r"C:\Program Files\Wireshark\dumpcap.exe"
    if not Path(path).exists():
        sys.exit("dumpcap was not found. Install Wireshark (with Npcap on Windows).")
    return path


def client_program(name: str) -> List[str]:
    """
    Which client runs in a scenario.

    Args:
        name: the scenario.
    Returns:
        The program and its first argument: the real client, or the one with a bug.
    """
    return ["broken_client.py", BROKEN[name]] if name in BROKEN else ["client.py"]


def start(command: List[str]) -> subprocess.Popen:
    """
    Start a program that stop() can end later.

    Args:
        command: the program and its arguments.
    Returns:
        The running program.
    """
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if WINDOWS else 0
    return subprocess.Popen(command, cwd=ROOT, creationflags=flags,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop(process: subprocess.Popen) -> None:
    """
    End a program as Ctrl+C does, so dumpcap can finish writing its file.

    Args:
        process: what start() returned. It is killed if it does not end in 5 seconds.
    """
    process.send_signal(signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
    try:
        process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def saved_the_source(server_log: Path, config: Path) -> bool:
    """
    Compare the message that the server saved with the one that was sent.

    Args:
        server_log: the log of the server. Its END event has the path of the saved file.
        config:     the input file of the scenario, which names the source.
    Returns:
        True if the two are equal, byte for byte. False also when nothing was saved.
    """
    source = load_message(Settings(**read_input_file(config)), config)
    events = [json.loads(line) for line in server_log.read_text(encoding="utf-8").splitlines()]
    ends = [event for event in events if event["event"] == "END"]
    if not ends or ends[0]["saved_to"] is None:
        return False
    return (ROOT / ends[0]["saved_to"]).read_bytes() == source


def record(name: str, dumpcap: str) -> bool:
    """
    Run and record one scenario.

        start dumpcap and the server, and give them time to get ready
        run the client until it ends
        stop the server and dumpcap, also after an error
        compare what the server saved with the source

    Args:
        name:    the name of its input file, without ".txt".
        dumpcap: the path of dumpcap.
    Returns:
        True if the server saved exactly the source.
    """
    config = SCENARIOS / f"{name}.txt"
    capture = CAPTURES / f"{name}.pcapng"
    client_log, server_log = CAPTURES / f"{name}_client.jsonl", CAPTURES / f"{name}_server.jsonl"
    options = ["--config", str(config.relative_to(ROOT)), "--port", str(PORT), "--quiet"]

    capturing = start([dumpcap, "-q", "-i", LOOPBACK, "-f", f"udp port {PORT}", "-w", str(capture)])
    server = start([sys.executable, "server.py", *options, "--log", str(server_log.relative_to(ROOT))])
    try:
        time.sleep(STARTUP)
        subprocess.run([sys.executable, *client_program(name), *options,
                        "--log", str(client_log.relative_to(ROOT))], cwd=ROOT, check=False)
        time.sleep(STARTUP)                         # dumpcap writes the last frames
    finally:
        stop(server)
        stop(capturing)

    return saved_the_source(server_log, config)


def main() -> None:
    """Record the scenarios that were asked for. Ends with code 1 if a real client failed."""
    all_names = sorted(path.stem for path in SCENARIOS.glob("[0-9]*.txt"))
    parser = argparse.ArgumentParser(description="Runs the scenarios and records them.")
    parser.add_argument("names", nargs="*", metavar="scenario",
                        help=f"which ones (default: all): {', '.join(all_names)}")
    names = parser.parse_args().names or all_names
    unknown = set(names) - set(all_names)
    if unknown:
        parser.error(f"unknown scenario: {', '.join(sorted(unknown))}")
    dumpcap = find_dumpcap()
    CAPTURES.mkdir(exist_ok=True)
    failed = []
    for name in names:
        print(f"\n===== {name} =====", flush=True)
        complete = record(name, dumpcap)
        if not complete and name not in BROKEN:         # a client with a bug may fail
            failed.append(name)
    print(f"\nFAILED: {', '.join(failed)}" if failed
          else "\nEvery scenario of the real client ended with exactly the same bytes at the server.")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
