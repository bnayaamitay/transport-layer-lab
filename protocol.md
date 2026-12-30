# Protocol: reliable transport over UDP

A client sends one message, a file or a typed text, to a server over UDP. UDP only delivers datagrams. It does not say whether they arrived, and it does not know which one comes first. This protocol adds what is missing, the same parts that TCP has: a handshake, numbered segments, a sliding window, acknowledgements, retransmissions and congestion control.

The examples are real messages from the recordings in `captures/`.

## 1. Overview

The protocol runs over UDP and IPv4 (`AF_INET`, `SOCK_DGRAM`). The server listens on port 5560 by default and can serve several clients at the same time. The data goes in one direction, from the client to the server, and one connection carries one message.

```
Client                                             Server
  |  SYN  ------------------------------------------->  |
  |  <------------------  SYN/ACK (max_msg_size, rwnd)  |
  |  ACK  ------------------------------------------->  |
  |                                                     |
  |  DATA M0  --------------------------------------->  |
  |  DATA M1  --------------------------------------->  |
  |  <-----------------------------------------  ACK 0  |
  |  <-----------------------------------------  ACK 1  |
  |  ...                                                |
  |                                                     |
  |  FIN (segments, bytes, sha256)  ----------------->  |
  |  <-------------------  FIN/ACK (ok, bytes, sha256)  |
```

## 2. Message format

### 2.1 One datagram, one message

Every datagram carries exactly one message: a header and, only in `DATA`, the bytes of the segment. The header is one JSON object on one line, in UTF-8, and it ends with a newline (`\n`, the byte `0x0a`). The data comes right after it:

```
{"type": "DATA", "conn": 22643, "seq": 0, "attempt": 1, "len": 20}\n
M0 is the beginning,
```

Over TCP a program has to mark the end of every message, because `recv` can return half a message, or two together. UDP keeps the borders: what one `sendto` sends is what one `recvfrom` returns. The only border we need is the one between the header and the data. The first `\n` is always that border, because `json.dumps` never writes a real newline.

### 2.2 Why the data is not inside the JSON

A segment is cut at an exact number of bytes, so it can end in the middle of a character (a Hebrew letter is two bytes in UTF-8), and half a character cannot be written inside a JSON string. Base64 would solve this, but the data would become a third larger, and unreadable in Wireshark. Raw bytes after the header can be anything: text in any encoding, or an image.

The JSON header has a price. In a `DATA` message it is about 67 bytes, while the header of TCP is 20. We preferred a header that can be read in Wireshark as it is.

### 2.3 Message types

| Type | Direction | Fields, besides `type` and `conn` | Meaning |
|------|-----------|-----------------------------------|---------|
| `SYN` | client → server | `attempt` | Opens a connection |
| `SYN/ACK` | server → client | `attempt`, `max_msg_size`, `rwnd` | Accepts it, and says how much the server can take |
| `ACK` | both | `ack`, and `max_msg_size` when it can change (section 4.2) | From the client: ends the handshake. From the server: confirms `DATA` |
| `DATA` | client → server | `seq`, `attempt`, `len`, and `part`, `parts` when the segment was split (section 4.3) | One segment |
| `FIN` | client → server | `attempt`, `segments`, `bytes`, `sha256` | Everything was sent |
| `FIN/ACK` | server → client | `ok`, `bytes`, `sha256` | Did the server get exactly the same bytes? |
| `RST` | server → client | `reason` | The server does not know this connection |

### 2.4 Fields

| Field | Type | Legal values | Meaning |
|-------|------|--------------|---------|
| `type` | string | one of the seven types | The message type |
| `conn` | integer | 1 or more | Connection number. The client picks a random one (10000 to 99999) for every run, so that late messages of an old run are not mixed with the new one |
| `seq` | integer | 0 or more | Sequence number of the segment: 0, 1, 2 and so on |
| `attempt` | integer | 1 or more | 1 is the first transmission, 2 the first retransmission. It tells the copies apart in the capture and in the log |
| `len` | integer | 0 or more | How many bytes of data come after the header |
| `part`, `parts` | integer | 1 or more, 2 or more | "Part 1 of 2" of a segment that was split |
| `ack` | integer | -1 or more | The highest sequence number that arrived with nothing missing before it. -1 means that no `DATA` arrived yet |
| `max_msg_size` | integer | 1 or more | The most bytes of data the server accepts in one `DATA` message, without the header |
| `rwnd` | integer | 1 or more | Receive window: how many segments after the ACK the server is ready to keep. Always 64 |
| `segments` | integer | 0 or more | How many segments the message was cut into |
| `bytes` | integer | 0 or more | Size of the whole message. In `FIN`: what the client sent. In `FIN/ACK`: what the server has |
| `sha256` | string | | SHA-256 of these bytes |
| `ok` | boolean | | `true` only if the server has exactly the bytes that the client sent |
| `reason` | string | | Why the connection was refused |

### 2.5 Illegal datagrams

Anyone can send anything to a UDP port, so every datagram is checked before it is used. The header must end with `\n` and be a JSON object, the type must be known, no field may be missing, every value must be legal, and `len` must be equal to the real number of bytes. A datagram that fails is ignored and written in the log with the reason (`IGNORED`). It gets no answer, because the program that sent it is probably not ours.

A legal message with a connection number that the server does not know gets an `RST`. This happens, for example, when the server was restarted in the middle of a transfer. The client then stops at once with a clear error, instead of sending into nowhere until it gives up.

```json
{"type": "RST", "conn": 12345, "reason": "unknown connection"}
```

## 3. Handshake

1. The client sends `SYN`.
2. The server answers `SYN/ACK` with the message size and the window it accepts.
3. The client sends `ACK` (with `ack` -1, because it did not receive any data) and starts to send `DATA`.

Every one of the three messages can be lost. Both sides have a timer, and the setting `timeout` decides how long it is.

| What was lost | What happens |
|---------------|--------------|
| `SYN` | The timer of the client runs out, and it sends the `SYN` again with `attempt` 2 |
| `SYN/ACK` | Both timers run out. The client sends the `SYN` again, and the server sends the `SYN/ACK` again. A `SYN` with the same `conn` from the same address belongs to the same connection, so it does not open a new one |
| `ACK` | Nobody has to wait. The client already sends `DATA`, and it does that only after it got the `SYN/ACK`. So the first `DATA` (or `FIN`) completes the handshake exactly like the `ACK`. If the timer of the server runs out before that, it sends the `SYN/ACK` again and the client answers with the `ACK` again |

The recording `7_lost_handshake` loses every message of the handshake once, and the transfer still ends well.

## 4. Message size

### 4.1 The limit

The server announces `max_msg_size` in the `SYN/ACK`. It comes from the setting `maximum_msg_size` of the server and can be 1 to 60,000 bytes. (A UDP datagram over IPv4 holds up to 65,507 bytes, and our header needs some of them.)

The client cuts the message into segments of exactly this size, and only the last one can be shorter. With a limit of 20, a message of 80 bytes becomes M0, M1, M2 and M3. An empty message is legal too: there is no `DATA` at all, and `segments` in the `FIN` is 0.

### 4.2 Dynamic message size

With `dynamic message size:True` the server writes `max_msg_size` in every `ACK`, and may change it:

| What the server sees | New size | Why |
|----------------------|----------|-----|
| A new gap: a segment is missing | half | The next loss costs fewer bytes |
| 8 segments in a row arrive in order | 25% more | Fewer headers for the same data |

The size stays between a quarter of the starting size and twice the starting size.

The client cuts a segment only when it sends it for the first time, so a new segment always has the size that is allowed at that moment. Segments that are already on their way when the size goes down are still accepted: the server refuses only what is larger than the largest size it ever announced.

### 4.3 A segment that became too large

In the recording `6_dynamic_size` M20 was cut with 500 bytes and got lost. When the client had to send it again, the limit was already 312. Sending 500 bytes would break the rule, and the segment cannot get a new number, because M21 and the ones after it already exist. So it keeps its number and goes out in parts:

```
{"type": "DATA", "conn": 87809, "seq": 20, "attempt": 2, "part": 1, "parts": 2, "len": 312}
{"type": "DATA", "conn": 87809, "seq": 20, "attempt": 2, "part": 2, "parts": 2, "len": 188}
```

M20 counts as received only when all its parts are there. Parts of different attempts are never joined. The size may have changed between the attempts, and then the segment was cut in other places.

## 5. Segments, window and ACK

### 5.1 Sequence numbers

The sequence number counts segments and not bytes as in TCP. A segment keeps its number and its content from the moment it is cut, so a number is enough to know what is missing, and M3 in the log is M3 in the capture.

### 5.2 Sliding window

The client may have several segments in flight, which means sent and not acknowledged yet. Their number is limited by the smallest of three:

- `window_size`: the setting of the user.
- `rwnd`: what the server announced in the `SYN/ACK`.
- The congestion window (section 7).

```
acknowledged | sent, waiting for an ACK | allowed to be sent | not yet
...  M3  M4  |  M5    M6    M7    M8    |      M9   M10      | M11 ...
                ^ base                     ^ next_seq
                |<---------------- window ------------------>|
```

Only an ACK moves the window forward.

### 5.3 What an ACK says

The server answers every `DATA` message at once. The ACK is cumulative: it carries the highest sequence number that arrived with nothing missing before it.

| What arrives | What the server has | Answer |
|--------------|---------------------|--------|
| M0 | M0 | `ACK 0` |
| M2, while M1 is missing | M0, and M2 on the side | `ACK 0` |
| M1 | M0, M1, M2 | `ACK 2` |

A lost ACK usually does no harm, because the next one says the same and more.

### 5.4 What the server does with a DATA message

| Status in the log | When | What the server does |
|-------------------|------|----------------------|
| `in order` | The segment after the last ACK | Adds it to the message, together with everything that waited behind it |
| `after a gap` | An earlier segment is missing | Keeps it on the side, and the ACK does not move |
| `duplicate` | It already has this segment | Throws it away. The ACK is sent again, because the first one may have been lost |
| `part` | Other parts of this segment are missing | Keeps it until all the parts are there |
| `too big` | Larger than any size it announced | Refuses it |
| `outside the window` | More than `rwnd` segments after the ACK | Refuses it |

### 5.5 What the client does with an ACK

`base` is the oldest segment without an ACK, and `next_seq` is the number of the next new segment.

| Status in the log | When | What the client does |
|-------------------|------|----------------------|
| `new` | `ack` is `base` to `next_seq` - 1 | Moves the window: `base` becomes `ack` + 1 |
| `duplicate` | `ack` is `base` - 1 | Counts it. The third one means that `base` was lost (section 6.2) |
| `old` | `ack` is less than `base` - 1 | Nothing. A later ACK already covered it |
| `never sent` | `ack` is `next_seq` or more | Nothing. This segment does not exist yet |

## 6. Timer and retransmissions

### 6.1 One timer, for the oldest segment

The client has one timer, and it belongs to the oldest segment without an ACK.

- It starts when a segment is sent and the timer is off.
- When an ACK moves the window, the next oldest segment gets a full `timeout` from that moment. If nothing is in flight, the timer stops.
- When it runs out, the client sends **only the oldest segment** again, and the timer starts from the beginning. The segments after it may be waiting at the server already.

The timeout is the number the user chose. TCP calculates it from the round trip time, and doubles it after every timeout (RFC 6298).

### 6.2 Three duplicate ACKs

The server repeats the same ACK for every segment that arrives after a gap. So three duplicate ACKs tell the client that `base` is missing while later segments do arrive. It sends `base` again immediately. This is called fast retransmit (RFC 5681), and it is much quicker than waiting for the timer.

It cannot always work. If the lost segment is the last one, or if fewer than 4 segments were in flight, there are not enough later segments to cause three duplicates, and only the timer is left. The recording `2_controlled_loss` shows both cases: M5 is found by three duplicate ACKs and M12, the last one, by the timer.

### 6.3 Several losses in one window

After a loss was found, by the timer or by duplicate ACKs, the client is in recovery until everything that was in flight at that moment is acknowledged. When a new ACK arrives and does not cover all of it, the segment after it is lost too, because the emulated network never changes the order. The client sends it again at once and does not wait for another sign, as in NewReno (RFC 6582). All of these losses are one congestion event, so the congestion window is cut only once, unless the timer runs out in the middle.

### 6.4 Giving up

A message that was sent 10 times without an answer, over at least 3 seconds, means that the other side is gone. The client ends with an error. The 3 seconds are for a user who chooses a timeout that is shorter than the round trip: 10 copies can leave before the first ACK had time to come back.

### 6.5 Round trip time

The RTT is the time from the moment a segment is sent until the ACK that carries its number. It is not measured when one of the segments that the ACK covers was sent more than once (Karn's algorithm), because it is impossible to know which copy the ACK answers.

## 7. Congestion control

The user chooses `cubic` or `compound`. Both decide how many segments may be in flight, and both count the window in packets (one packet is one segment).

### 7.1 What both algorithms share

- The window starts at 2 packets, and `ssthresh` at 64. It is high on purpose, so that a loss ends slow start and not the limit.
- **Slow start**, while `cwnd` is below `ssthresh`: +1 packet for every ACK that moves the window. This doubles the window every round trip.
- **Congestion avoidance**, from `ssthresh` on: slow growth, different in each algorithm.
- The window never grows above the smaller of `window_size` and `rwnd`. The client could not use more, so growing further would mean nothing.
- During a recovery (section 6.3) the window does not grow.

### 7.2 CUBIC

After a congestion event the window follows a cubic function of the time that passed since it:

```
W(t) = C * (t - K)^3 + Wmax          K = cbrt(Wmax * (1 - beta) / C)          C = 0.4, beta = 0.7
```

`Wmax` is the window just before the event, `t` is in seconds, and `K` is the time it takes to come back to `Wmax`. At first the window grows quickly, near `Wmax` it is almost flat, and after `Wmax` it grows quickly again.

| Event | What changes |
|-------|--------------|
| ACK, congestion avoidance | `cwnd += (W(t) - cwnd) / cwnd`, and never down. A whole window of ACKs closes the gap to `W(t)`, so there are no jumps |
| Three duplicate ACKs | `Wmax = cwnd`, `cwnd = 0.7 * cwnd`, `ssthresh = cwnd` (at least 2), `t` starts again |
| Timeout | `Wmax = cwnd`, `ssthresh = 0.7 * cwnd` (at least 2), `cwnd = 1`, `t` starts again |

For example, the first loss in the recording `3_cubic` came when the window was 64. The window went down to 44.8, and K is 3.63 seconds.

### 7.3 Compound TCP

The window is the sum of two windows: `cwnd` reacts to losses, and `dwnd` reacts to the delay.

```
window   = min(cwnd + dwnd, limit)
Expected = window / baseRTT                       the rate if no packet had to wait
Actual   = window / RTT                           the rate we really get
diff     = (Expected - Actual) * baseRTT          packets that wait in the queue
```

`RTT` is the last measurement and `baseRTT` the lowest one so far.

| Event | What changes |
|-------|--------------|
| ACK, congestion avoidance | `cwnd += 1 / window`, which is +1 per round trip |
| Once per round trip, `diff` < 3 | The queue is short: `dwnd += 0.5 * window^0.75 - 1` (never down) |
| Once per round trip, `diff` ≥ 3 | The queue is long: `dwnd -= diff` (not below 0), even if nothing was lost |
| Three duplicate ACKs | The whole window becomes half of what it was, and `ssthresh = cwnd` (at least 2) |
| Timeout | `ssthresh` = half of the window (at least 2), `cwnd = 1`, `dwnd = 0` |

In slow start `dwnd` does not change. A round trip ends with the ACK of the first segment that was sent after it began.

The formulas are from the Compound TCP paper, but two constants are ours. The paper uses α = 1/8 and starts with γ = 30, for windows of hundreds of packets. Our window is at most 64. With α = 1/8, `dwnd` would not grow at all while the window is below 16 packets, and a queue of 30 packets is almost half of our largest window. Most of the time Compound would behave like plain TCP Reno. We scaled them to α = 0.5 and γ = 3.

### 7.4 Two timeouts in a row

A second timeout of the same segment is still the same congestion event. The window is already 1, so `Wmax` and `ssthresh` keep their values. Otherwise the algorithm would remember 1 as the size that caused the problem, and would take a very long time to grow again.

### 7.5 What a real TCP has and we do not

CUBIC in real systems (RFC 9438) also has a "Reno-friendly region": when the window is small or the round trip is short, it grows at least as fast as Reno would. We implemented the cubic function alone. This matters when comparing the two algorithms. After a loss at a small window our CUBIC needs seconds to grow, because K is measured in seconds and does not depend on the round trip time.

## 8. The emulated network

On loopback nothing gets lost, and a round trip takes microseconds. So the client adds loss and delay by itself to every `DATA` message, before it calls `sendto`:

```
sender --> lost? --> queue: wait delay_ms +- 10 ms --> sendto() --> loopback
             |
             v
     DROPPED in the log
```

- **Loss.** For every transmission the client draws a number in [0, 1). If it is smaller than `loss_prob`, the message is not sent at all and is written in the log as `DROPPED`.
- **Delay.** Every other message waits `delay_ms` plus a random jitter of -10 to +10 ms. The messages leave in the order they entered, so a burst piles up behind its slowest message, and the RTT rises above `baseRTT`. This is what `dwnd` of Compound TCP reacts to. With `delay_ms:0` there is no jitter either.
- **Seed.** Both random numbers are drawn for every transmission, even when one of them is not needed. With the same `seed`, transmission number *n* has the same fate in every run, and this is what makes the comparison of CUBIC and Compound fair.
- **Controlled loss.** The setting `drop` names messages to lose on purpose, for example `drop:DATA 5, DATA 12`. Every name loses one message, so the retransmission gets through.

Retransmissions go through the same network, and can be lost too. All the messages that are not `DATA` are sent at once, and only `drop` can lose them.

**Why the loss is on the side of the sender.** If the receiver threw messages away, they would still be in the capture, and the capture and the log would tell two different stories. A message that was dropped before `sendto` is in the log and not in the capture, so both describe the same reality.

**What this means for the capture.** A `DATA` frame appears only after its delay. The capture looks as if it was taken next to the server: the ACK usually comes less than a millisecond after the `DATA`. The real round trip time is in the log of the client.

## 9. Closing

After the last ACK the client sends `FIN` with the number of segments, the number of bytes and the SHA-256 of the whole message. The server compares all three with what it has, saves the message if they are equal, and answers `FIN/ACK` with `ok`. The number of segments alone is not enough, because it says nothing about the content.

If the `FIN` or the `FIN/ACK` is lost, the timer of the client runs out and it sends the `FIN` again. The server remembers the result and gives the same answer again. It forgets a connection after 5 minutes without a message from the client.

## 10. The log

Each program writes one JSON object per line. `time` is the wall clock in seconds since 1970, the same clock that Wireshark uses for the frames, so an event can be placed next to its frame.

```json
{"time": 1798621803.969057, "event": "DROPPED", "conn": 22643, "type": "DATA", "seq": 1, "attempt": 1, "cause": "controlled loss"}
{"time": 1798621805.038526, "event": "TIMEOUT", "conn": 22643, "type": "DATA", "seq": 1, "timeout_s": 1.0}
{"time": 1798621805.038715, "event": "WINDOW", "conn": 22643, "old": 2, "new": 1.0, "cause": "timeout", "seq": 1, "cwnd": 1.0, "ssthresh": 2.0, "w_max": 2, "k": 1.145}
```

| Event | Meaning |
|-------|---------|
| `START`, `CONNECTED`, `END` | The settings of the run, the end of the handshake, and the summary |
| `SEND` | A message was sent. For `DATA`: it entered the emulated network. It also says why (`new`, `timeout`, `duplicate ACKs`, `next hole`), and how many segments were in flight |
| `DROPPED` | The emulated network lost it |
| `WIRE` | A `DATA` message finished its delay and was really sent |
| `RECEIVED` | A message arrived, with its status (sections 5.4 and 5.5) |
| `TIMEOUT` | The timer ran out |
| `LOSS` | A loss was found by three duplicate ACKs |
| `WINDOW` | The congestion window changed: old value, new value, the cause, the `seq` or the `ack` that caused it, and the variables of the algorithm (CUBIC: `cwnd`, `ssthresh`, `w_max`, `k`. Compound: `cwnd`, `dwnd`, `ssthresh`, `rtt_ms`, `base_rtt_ms`, `diff`) |
| `MAX_MSG_SIZE` | The maximum message size changed |
| `IGNORED` | An illegal datagram, or a message of another connection |
| `WARNING`, `ERROR` | A setting that makes no sense, or a run that failed |

## 11. A full conversation

This is the recording `5_small_window`: 80 bytes in messages of 20, a window of 2, a timeout of 1 second, and M1 is lost on purpose. The number on the left is the frame in the capture. The lines without a number are from the log of the client, because they never reached the network.

```
 1  0.000  C -> S  {"type": "SYN", "conn": 22643, "attempt": 1}
 2  0.000  S -> C  {"type": "SYN/ACK", "conn": 22643, "attempt": 1, "max_msg_size": 20, "rwnd": 64}
 3  0.001  C -> S  {"type": "ACK", "conn": 22643, "ack": -1}
    0.002          M0 and M1 enter the network. M1 is DROPPED
 4  0.059  C -> S  {"type": "DATA", "conn": 22643, "seq": 0, "attempt": 1, "len": 20}     M0 is the beginning,
 5  0.059  S -> C  {"type": "ACK", "conn": 22643, "ack": 0}
 6  0.109  C -> S  {"type": "DATA", "conn": 22643, "seq": 2, "attempt": 1, "len": 20}     M2 does not wait and
 7  0.109  S -> C  {"type": "ACK", "conn": 22643, "ack": 0}
    1.071          TIMEOUT of M1
 8  1.128  C -> S  {"type": "DATA", "conn": 22643, "seq": 1, "attempt": 2, "len": 20}      M1 comes after it,
 9  1.128  S -> C  {"type": "ACK", "conn": 22643, "ack": 2}
10  1.169  C -> S  {"type": "DATA", "conn": 22643, "seq": 3, "attempt": 1, "len": 20}      M3 closes the text.
11  1.170  S -> C  {"type": "ACK", "conn": 22643, "ack": 3}
12  1.170  C -> S  {"type": "FIN", "conn": 22643, "attempt": 1, "segments": 4, "bytes": 80, "sha256": "9e29e5e1..."}
13  1.172  S -> C  {"type": "FIN/ACK", "conn": 22643, "ok": true, "bytes": 80, "sha256": "9e29e5e1..."}
```

- Frame 7 repeats `ACK 0`, although M2 arrived. The server has M2 but cannot confirm it, because M1 is missing.
- The window is 2, and both places are taken by M1 and M2. So the client cannot send M3, one duplicate ACK is not enough for a fast retransmit, and only the timer can help.
- After the timeout only M1 is sent again, and frame 9 jumps straight to `ACK 2`. M2 did not have to be sent again.

## 12. Sources

- [RFC 5681](https://www.rfc-editor.org/rfc/rfc5681): slow start, congestion avoidance and fast retransmit.
- [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298): the retransmission timer and Karn's algorithm.
- [RFC 6582](https://www.rfc-editor.org/rfc/rfc6582): NewReno, several losses in one window.
- [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438): CUBIC.
- Tan, Song, Zhang and Sridharan, "A Compound TCP Approach for High-speed and Long Distance Networks", INFOCOM 2006, and the [Internet-Draft of Compound TCP](https://datatracker.ietf.org/doc/html/draft-sridharan-tcpm-ctcp-02).
