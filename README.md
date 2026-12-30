# Reliable Transport over UDP

A client and a server that transfer a message reliably over UDP. The protocol does by itself what TCP
normally does: a handshake, segments with sequence numbers, a sliding window, cumulative ACKs,
retransmissions, and congestion control with two algorithms, CUBIC and Compound TCP.

A dashboard rebuilds the whole process from a Wireshark capture and checks it automatically.

**Work in progress.** Every part has its own issue and pull request.

## Installation

Requires Python 3.10 or later.

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows   (Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
```

## Running

```bash
python server.py --config input_config.txt      # in one terminal
python client.py --config input_config.txt      # in another one
```

`python record.py` runs all the scenarios of the folder `scenarios/` and records them with Wireshark's
dumpcap. The captures and the logs are in `captures/`.

```bash
streamlit run dashboard/app.py
```

## Tests

```bash
python -m pytest
```
