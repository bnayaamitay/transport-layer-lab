# Reliable Transport over UDP

A client sends a file to a server over UDP, and the two programs do by themselves what TCP normally does: a handshake, numbered segments, a sliding window, cumulative ACKs, a timer with retransmissions, and congestion control with two algorithms, CUBIC and Compound TCP. The full protocol, with the reasoning behind each decision, is in [protocol.md](protocol.md).

A dashboard reads the Wireshark capture and the logs of a run, rebuilds the process message by message, and checks automatically that the rules were kept. It is described in [dashboard/README.md](dashboard/README.md).

Requires Python 3.10 or newer.

## Installation

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows   (Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
```

The client and the server use only the standard library, so they also run without the installation. The packages are for the dashboard and for the tests.

## Running

Each program runs in its own terminal, and both can read the same input file:

```bash
# terminal 1
python server.py --config input_config.txt

# terminal 2
python client.py --config input_config.txt
```

The server saves the message in the folder `received/`, after checking that it is identical to the source, and keeps waiting for more clients. Ctrl+C stops it.

There are three ways to choose the settings:

```bash
python client.py --config input_config.txt                   # an input file
python client.py --config input_config.txt --cc compound     # an input file, with one change
python client.py --text "hello" --window-size 4              # the command line only
python client.py                                             # the program asks for every setting
```

A setting on the command line is stronger than the same setting in the input file. A setting that was not given at all has its default value.

## Settings

The input file has one `name:value` line for every setting. Lines that start with `#` are comments.

```
message:"./input.txt"
maximum_msg_size:400
window_size:4
timeout:5
dynamic message size:False
cc:cubic
loss_prob:0.02
delay_ms:50
seed:1
```

| In the input file | On the command line | Default | Used by | Meaning |
|-------------------|---------------------|---------|---------|---------|
| `message` | `--message` | none | client | Path of the file to send. A relative path is looked for in the current folder, and then next to the input file |
| `text` | `--text` | none | client | The message itself, instead of a file. If both are given, `text` is sent |
| `maximum_msg_size` | `--maximum-msg-size` | 400 | server | Most bytes of data in one `DATA` message, 1 to 60000 |
| `dynamic message size` | `--dynamic-message-size` | False | server | May the server change this size during the transfer? |
| `window_size` | `--window-size` | 4 | client | How many segments may be in flight without an ACK, 1 or more |
| `timeout` | `--timeout` | 5 | both | Seconds until a message is sent again, above 0 |
| `cc` | `--cc` | cubic | client | Congestion control: `cubic` or `compound` |
| `loss_prob` | `--loss-prob` | 0.02 | client | The chance to lose a `DATA` message, 0 to 0.1 |
| `delay_ms` | `--delay-ms` | 50 | client | Delay of every `DATA` message, with a random change of up to 10 ms in each direction |
| `seed` | `--seed` | 1 | client | The same seed gives the same losses and the same delays |
| `drop` | `--drop` | none | both | Messages to lose on purpose, once each |

Each program takes from the file only the settings that belong to it. A name that does not exist, or a value that is not legal, stops the program with an explanation. Skipping it silently would run with a value that nobody asked for.

`drop` creates a controlled loss, for example `drop:SYN, DATA 3, ACK 5`. `DATA 3` is the segment M3, `ACK 5` is an ACK of data with the number 5, and `ACK` alone is the third message of the handshake. The client loses the messages that it sends, and the server loses the ones that it sends.

Both programs also have `--host`, `--port` (5560), `--log FILE` and `--quiet`, and the server has `--output FOLDER`. `python client.py --help` shows all of them.

## Reading the output

Part of the output of the client, when M1 is lost on purpose:

```
[client] 11:53:19.746  -> M0  20 bytes  (1 in flight, window 2)
[client] 11:53:19.746  -> M1  20 bytes  (2 in flight, window 2)
[client] 11:53:19.746  xx M1  DROPPED, controlled loss
[client] 11:53:19.805  <- ACK 0  new, RTT 59.5 ms
[client] 11:53:19.806  -> M2  20 bytes  (2 in flight, window 2)
[client] 11:53:19.856  <- ACK 0  duplicate (1)
[client] 11:53:20.812  !! TIMEOUT of M1
[client] 11:53:20.812     window 2.0 -> 1.0  (timeout)
[client] 11:53:20.812  -> M1  20 bytes  attempt 2 (timeout)
[client] 11:53:20.870  <- ACK 2  new
```

| Symbol | Meaning |
|--------|---------|
| `->` | A message was sent |
| `<-` | A message was received |
| `xx` | The emulated network lost a message, so it was never really sent |
| `!!` | A problem was found: a timeout, or three duplicate ACKs |

At the end the client prints a summary: the time, the throughput, the number of retransmissions and timeouts, and whether the server has an identical copy.

Every run also writes a log file in the folder `logs/`, with one JSON object per line. It has everything that is on the screen and more, and its events are listed in [protocol.md](protocol.md#10-the-log).

## Recorded scenarios

Every input file in `scenarios/` was run and recorded. The folder `captures/` has three files for each one: the capture (`.pcapng`), the log of the client and the log of the server.

| Scenario | What it shows | What happened |
|----------|---------------|---------------|
| `1_no_loss` | A normal run, nothing is lost | 0.18 s, nothing was sent again |
| `2_controlled_loss` | M5 and M12 are lost on purpose | M5 was found by three duplicate ACKs, and M12 by the timer |
| `3_cubic` | 400 KB over a network that loses 2%, with CUBIC | 14.4 s, 222 kbps |
| `4_compound` | The same file and the same network, with Compound TCP | 5.9 s, 540 kbps |
| `5_small_window` | 80 bytes in messages of 20, a window of 2, M1 is lost | The server kept M2 and confirmed it only after M1 came |
| `6_dynamic_size` | The server changes the message size during the transfer | Two lost segments were sent again in parts, because the size went down |
| `7_lost_handshake` | Every message of the handshake and of the closing is lost once | Everything was sent again, and the content is identical |
| `8_broken_window` | A client with a bug on purpose: it sends one segment more than the window allows | The content is identical, but the dashboard reports FAIL |
| `9_broken_timeout` | A client with a bug on purpose: after a timeout it does not send again | The content is not complete, and the dashboard shows where it went wrong |

To record them again (Wireshark must be installed, with Npcap and its loopback adapter on Windows):

```bash
python record.py                          # all of them
python record.py 3_cubic 4_compound       # only these
```

The scenarios 8 and 9 use `broken_client.py`. It is the real client with one method replaced, and it exists only to see that the checks of the dashboard notice a bug.

## CUBIC and Compound TCP

The scenarios 3 and 4 have the same file, the same settings and the same seed. The network lost exactly the same 21 transmissions in both, so the only difference is the algorithm.

| | CUBIC | Compound TCP |
|---|---|---|
| Total time | 14.43 s | 5.93 s |
| Throughput | 221.7 kbps | 540.0 kbps |
| Retransmissions | 21 | 21 |
| Timeouts | 6 | 1 |
| Average window | 5.7 packets | 11.3 packets |

For the first 3.3 seconds CUBIC was ahead, because it keeps 70% of the window after a loss and Compound only 50%. After that its window was too small. The cubic function counts seconds, while a round trip here takes about 60 ms, so at this loss rate the next loss came long before the window had time to grow. With fewer than 4 packets in flight a loss cannot cause three duplicate ACKs, and every loss then costs a full second of waiting for the timer. Compound grows with every round trip, and its delay-based window helps it to recover.

This is a result for a short round trip and small windows. CUBIC was designed for the opposite: long distances and large windows. CUBIC in real systems also has a rule for this situation that is not part of our version ([protocol.md, section 7.5](protocol.md#75-what-a-real-tcp-has-and-we-do-not)).

## Dashboard

```bash
streamlit run dashboard/app.py
```

The browser opens at http://localhost:8501. The recordings are already in the list. The tab **Transport** shows one run with the automatic checks, and the tab **Compare** shows CUBIC next to Compound TCP.

## Project layout

| File | Role |
|------|------|
| `client.py`, `server.py` | The two programs: sockets, handshake, closing |
| `messages.py` | The message format, shared by both |
| `sender.py`, `receiver.py` | The sliding window, the timer and the ACK numbers, without sockets |
| `congestion.py` | CUBIC and Compound TCP |
| `network.py` | The way to the socket, with the emulated loss and delay |
| `settings.py`, `event_log.py` | The input file and the command line, the log and the output |
| `record.py`, `broken_client.py` | Recording the scenarios, and the client with a bug on purpose |
| `dashboard/` | The dashboard |

## Tests

```bash
python -m pytest
```

The sender, the receiver and the congestion control are tested without sockets and with a clock that the test moves by hand, so a timeout of 5 seconds takes no time. The whole system is tested over real sockets. A few tests of the dashboard compare it with web recordings that are not in this repository, and they are skipped.

## Capturing with Wireshark

On Windows, pick the `Adapter for loopback traffic capture` interface. Useful filters:

- `udp.port == 5560`: only our protocol.
- `frame contains "DATA"`: only the messages that carry data.
- `frame contains "\"seq\": 1,"`: everything that happened to M1.
- `frame contains "\"attempt\": 2"`: messages that were sent for the second time.

Every header is text, so it can be read in the packet bytes. To see it as text in the packet list, turn on *Edit → Preferences → Protocols → Data → Show data as text*, and then right-click the line *Text* of a packet and choose *Apply as Column*.
