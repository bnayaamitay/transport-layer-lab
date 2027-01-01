"""
ai_assistant.py
===============
Answers free-text questions about a capture using Google Gemini.

Important design decisions (see README):
1. The model NEVER receives the PCAP file. It receives only a JSON "context"
   that our own code (pcap_analyzer.py) already extracted.
2. Facts that require calculation (slowest request, counts per host/status...)
   are computed by Python and given to the model as "precomputed_facts", so the
   model does not have to do arithmetic over long tables (a source of errors).
3. The model must return JSON with the answer AND the evidence (frames +
   timestamps). Our code then verifies every cited frame against the real
   packet table, so hallucinated evidence is detected and shown to the user.
4. Personal data (emails, phone numbers) can be masked before anything is sent.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

import pandas as pd

import transport
from checks import run_checks
from pcap_analyzer import CaptureAnalysis, stream_timeline

# A light "lite" Gemini model, to keep token usage low.
DEFAULT_MODEL = "gemini-3.5-flash-lite"

# Each attempt gives up after this many seconds instead of loading forever.
REQUEST_TIMEOUT_S = 25

# Limits that keep the prompt small enough for the free tier.
MAX_TRANSACTIONS_IN_CONTEXT = 150
MAX_STREAM_PACKETS_IN_CONTEXT = 120
MAX_TLS_STREAMS_IN_CONTEXT = 40
MAX_RUNS_IN_CONTEXT = 3
MAX_RUN_EVENTS_IN_CONTEXT = 100
MAX_CHECK_EVIDENCE_IN_CONTEXT = 10
TIMESTAMP_TOLERANCE_S = 0.002   # allowed difference when checking a cited timestamp
NOT_CHECKED = "⚠️ not checked: no frame and no time"

SYSTEM_PROMPT = """You are a network-traffic analyst helping someone understand a packet capture.

RULES:
1. Answer ONLY from the JSON context you are given. It was extracted from the capture by
   a parser; you do not have the capture itself. Never invent frames, IPs, hosts or numbers.
2. Prefer the values in "precomputed_facts" over computing things yourself
   (they were calculated exactly by code). If you must count or compare, say so.
   Individual packet sizes (largest / smallest packet, top 5 largest) are in
   "precomputed_facts" as largest_packet, smallest_packet and top_5_largest_packets.
3. Times: "request_time_s" / "rel_time" are seconds from the start of the capture.
   "response_time_ms" = time between the request frame and the response frame.
4. Frame numbers are Wireshark frame numbers. HTTP messages that span several TCP segments
   are reported at the frame that completed them (like Wireshark).
5. Every answer must cite evidence: the frame numbers (and their timestamps) that support it.
   Only cite frames that appear in the context.
6. If the context does not contain enough information, say so clearly and set confidence to "low".
7. Answer in the language that is written after the question.
   Keep technical terms (HTTP, frame, TCP, status code) in English.
8. "reliable_udp_runs", if it is there, is a transfer with our own reliable protocol over UDP.
   M5 is the segment with sequence number 5. An event whose frame is null happened inside the
   program and is known only from its log: a message that was dropped before it reached the
   network, or a timeout. To cite it, write null as the frame and copy its time exactly.
   The settings and the numbers of a run are not events. Do not put them in the evidence:
   cite frames or events that show them, and if there are none leave the evidence empty.

Return ONLY a JSON object with this exact structure:
{
  "answer": "the answer, short and precise (markdown allowed)",
  "evidence": [
    {"frame": <int, or null for an event of the log>, "timestamp_s": <float seconds from capture start or null>,
     "description": "what this frame shows"}
  ],
  "confidence": "high" | "medium" | "low",
  "caveats": "limitations / assumptions, or empty string"
}"""


# ---------------------------------------------------------------------------
# Privacy: masking personal data before sending it to an external service
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+")
PHONE_RE = re.compile(r"(?<![\d.])(?:\+972|0)(?:[-\s]?\d){8,9}(?![\d.])")


def mask_personal_data(text: str) -> str:
    """
    Hide personal data before text is sent to an external service.

    Args:
        text: any text (e.g. the JSON context).
    Returns:
        The text with e-mail addresses replaced by <EMAIL-MASKED> and Israeli
        phone numbers by <PHONE-MASKED>.
    """
    text = EMAIL_RE.sub("<EMAIL-MASKED>", text)
    return PHONE_RE.sub("<PHONE-MASKED>", text)


# ---------------------------------------------------------------------------
# Building the context
# ---------------------------------------------------------------------------

def _clean(value):
    """
    Make a pandas / numpy value JSON-serialisable.

    Args:
        value: a value from a data frame.
    Returns:
        None for NaN, a plain Python number for a numpy number, else the value itself.
    """
    if isinstance(value, float) and pd.isna(value):
        return None
    if hasattr(value, "item"):          # numpy scalar
        return value.item()
    return value


def _transaction_for_context(transaction: pd.Series) -> dict:
    """
    A compact version of one HTTP transaction for the model.

    Args:
        transaction: one row of analysis.transactions.
    Returns:
        A JSON-ready dict (long fields such as the URI and the body are cut).
    """
    return {
        "id": _clean(transaction["id"]),
        "tcp_stream": _clean(transaction["stream"]),
        "request_frame": _clean(transaction["request_frame"]),
        "response_frame": _clean(transaction["response_frame"]),
        "request_time_s": round(float(transaction["request_time"]), 6),
        "response_time_ms": _clean(transaction["response_time_ms"]),
        "method": transaction["method"],
        "host": transaction["host"],
        "uri": (transaction["uri"] or "")[:150],
        "http_version": transaction["http_version"],
        "client": f"{transaction['client_ip']}:{transaction['client_port']}",
        "server": f"{transaction['server_ip']}:{transaction['server_port']}",
        "status": _clean(transaction["status"]),
        "reason": transaction["reason"],
        "content_type": _clean(transaction["content_type"]),
        "content_length": _clean(transaction["content_length"]),
        "server_header": _clean(transaction["server_header"]),
        "user_agent": transaction["user_agent"],
        "response_tcp_segments": _clean(transaction["response_segments"]),
        "response_segment_frames": list(transaction["response_segment_frames"]),
        "query_params": transaction["query_params"],
        "form_params": transaction["form_params"],
        "request_body_preview": (transaction["request_body"] or "")[:400],
    }


def _packet_fact(packet: pd.Series) -> dict:
    """
    The size facts of one packet.

    Args:
        packet: one row of the packet table.
    Returns:
        frame, length_bytes, time_s (seconds from the start of the capture), src, dst, protocol.
    """
    return {"frame": int(packet["frame"]), "length_bytes": int(packet["length"]),
            "time_s": round(float(packet["rel_time"]), 6),
            "src": packet["src"], "dst": packet["dst"], "protocol": packet["protocol"]}


def _packet_size_facts(packets: pd.DataFrame) -> dict:
    """
    The largest, the smallest and the 5 largest packets (useful for every
    capture, including ones without HTTP).

    Args:
        packets: the packet table.
    Returns:
        largest_packet, smallest_packet and top_5_largest_packets, or {} for no packets.
    """
    if packets.empty:
        return {}
    return {
        "largest_packet": _packet_fact(packets.loc[packets["length"].idxmax()]),
        "smallest_packet": _packet_fact(packets.loc[packets["length"].idxmin()]),
        "top_5_largest_packets": [_packet_fact(packet) for _, packet
                                  in packets.nlargest(5, "length").iterrows()],
    }


def _request_text(transaction: pd.Series) -> str:
    """
    The request of a transaction as short text.

    Args:
        transaction: one row of analysis.transactions.
    Returns:
        For example "GET httpbin.org/forms/post".
    """
    return f"{transaction['method']} {transaction['host']}{transaction['path']}"


def _timed_transaction(transaction: pd.Series) -> dict:
    """
    An answered transaction with its frames and response time (for slowest / fastest).

    Args:
        transaction: one row of analysis.transactions.
    Returns:
        id, request_frame, response_frame, response_time_ms and request.
    """
    return {"id": int(transaction["id"]), "request_frame": int(transaction["request_frame"]),
            "response_frame": int(transaction["response_frame"]),
            "response_time_ms": float(transaction["response_time_ms"]),
            "request": _request_text(transaction)}


def _response_time_facts(transactions: pd.DataFrame) -> dict:
    """
    The slowest and the fastest answered transaction, and the average response time.

    Args:
        transactions: the HTTP transactions table.
    Returns:
        slowest_transaction, fastest_transaction and average_response_time_ms,
        or {} when no request was answered.
    """
    answered = transactions.dropna(subset=["response_time_ms"])
    if answered.empty:
        return {}
    return {
        "slowest_transaction": _timed_transaction(answered.loc[answered["response_time_ms"].idxmax()]),
        "fastest_transaction": _timed_transaction(answered.loc[answered["response_time_ms"].idxmin()]),
        "average_response_time_ms": round(float(answered["response_time_ms"].mean()), 3),
    }


def _http_count_facts(transactions: pd.DataFrame) -> dict:
    """
    Counts per status code, host and method, the errors and the unanswered requests.

    Args:
        transactions: the HTTP transactions table.
    Returns:
        status_code_counts, requests_per_host, requests_per_method, http_errors
        (status 400 and up) and requests_without_response.
    """
    return {
        "status_code_counts": {str(int(status)): int(count) for status, count
                               in transactions["status"].dropna().value_counts().items()},
        "requests_per_host": {host: int(count) for host, count
                              in transactions["host"].value_counts().items()},
        "requests_per_method": {method: int(count) for method, count
                                in transactions["method"].value_counts().items()},
        "http_errors": [
            {"id": int(transaction["id"]), "status": int(transaction["status"]),
             "request_frame": int(transaction["request_frame"]),
             "response_frame": int(transaction["response_frame"]), "request": _request_text(transaction)}
            for _, transaction in transactions[transactions["status"] >= 400].iterrows()],
        "requests_without_response": [
            {"id": int(transaction["id"]), "request_frame": int(transaction["request_frame"]),
             "request": _request_text(transaction), "tcp_stream": int(transaction["stream"])}
            for _, transaction in transactions[transactions["response_frame"].isna()].iterrows()],
    }


def compute_facts(analysis: CaptureAnalysis) -> dict:
    """
    Facts computed exactly by Python, so the model does not have to count or compare.

    Args:
        analysis: the analysed capture.
    Returns:
        Packet-size facts, then (if there is HTTP) the number of transactions,
        response-time facts and counts; without HTTP, a note that says so.
    """
    facts = _packet_size_facts(analysis.packets)
    transactions = analysis.transactions
    if transactions.empty:
        facts["note"] = "No HTTP (clear-text) transactions were found in this capture."
        return facts
    facts["http_transaction_count"] = int(len(transactions))
    facts.update(_response_time_facts(transactions))
    facts.update(_http_count_facts(transactions))
    return facts


def _stream_events(stream: pd.Series, timeline: pd.DataFrame) -> list[str]:
    """
    What happened on a TCP connection, in plain sentences.

    Args:
        stream: one row of analysis.streams.
        timeline: its packets (from stream_timeline).
    Returns:
        Sentences about the handshake, and how the connection ended (FIN, RST, or still open).
    """
    flags = timeline["tcp_flags"]
    fin_count, rst_count = int(stream["fin"]), int(stream["rst"])
    handshake = flags.str.fullmatch("SYN").any() and flags.str.fullmatch("SYN, ACK").any()
    events = []
    if handshake:
        events.append("TCP three-way handshake (SYN, SYN-ACK, ACK) was captured")
    else:
        events.append("No complete handshake in the capture (connection started before the capture or was cut)")
    if fin_count:
        events.append(f"Connection closed with FIN ({fin_count} FIN packets)")
    if rst_count:
        rst_frames = timeline[flags.str.contains("RST")]["frame"].tolist()
        events.append(f"Connection reset with RST in frames {rst_frames}")
    if not fin_count and not rst_count:
        events.append("No FIN/RST seen - connection was still open when the capture ended")
    return events


def _packet_list(timeline: pd.DataFrame) -> list[dict]:
    """
    The packets of a stream for the model.

    Args:
        timeline: the packets (from stream_timeline).
    Returns:
        The first MAX_STREAM_PACKETS_IN_CONTEXT packets, as JSON-ready dicts.
    """
    return [
        {"frame": int(packet.frame), "rel_time": round(float(packet.rel_time), 6),
         "direction": packet.direction, "flags": packet.tcp_flags,
         "payload_len": int(packet.payload_len), "info": packet.info}
        for packet in timeline.head(MAX_STREAM_PACKETS_IN_CONTEXT).itertuples()
    ]


def describe_stream(analysis: CaptureAnalysis, stream_index: int) -> dict:
    """
    A description of one TCP stream, computed by code (used for "what happened in stream X").

    Args:
        analysis: the analysed capture.
        stream_index: the stream number.
    Returns:
        Its endpoints, protocol, sizes, frames and times, the events (handshake,
        FIN / RST), the ids of its HTTP transactions and its packet list.
    """
    stream = analysis.streams[analysis.streams["stream"] == stream_index].iloc[0]
    timeline = stream_timeline(analysis, stream_index)
    transactions = analysis.transactions
    stream_transactions = (transactions[transactions["stream"] == stream_index]
                           if not transactions.empty else transactions)
    return {
        "tcp_stream": int(stream_index),
        "client": stream["client"], "server": stream["server"],
        "application_protocol": stream["app_protocol"],
        "tls_server_name_sni": stream["sni"],
        "packets": int(stream["packets"]), "bytes": int(stream["bytes"]),
        "client_payload_bytes": int(stream["client_payload_bytes"]),
        "server_payload_bytes": int(stream["server_payload_bytes"]),
        "first_frame": int(stream["first_frame"]), "last_frame": int(stream["last_frame"]),
        "start_s": round(float(stream["start_rel"]), 6),
        "duration_s": round(float(stream["duration"]), 6),
        "events": _stream_events(stream, timeline),
        "http_transaction_ids": ([int(number) for number in stream_transactions["id"]]
                                 if not stream_transactions.empty else []),
        "packets_truncated": len(timeline) > MAX_STREAM_PACKETS_IN_CONTEXT,
        "packet_list": _packet_list(timeline),
    }


def _summary_for_context(summary: dict) -> dict:
    """
    The capture summary under the names the model sees (start_time, protocol_packet_counts...).

    Args:
        summary: analysis.summary.
    Returns:
        The same values, as a JSON-ready dict.
    """
    return {
        "file": summary["file"], "packet_count": summary["packet_count"],
        "start_time": summary["start"], "end_time": summary["end"],
        "duration_s": summary["duration_s"],
        "total_bytes": summary["total_bytes"], "protocol_packet_counts": summary["protocols"],
        "tcp_stream_count": summary["tcp_streams"], "likely_local_host": summary["likely_local_host"],
        "top_endpoints": summary["top_endpoints"], "top_conversations": summary["top_conversations"],
    }


def _tls_streams_for_context(streams: pd.DataFrame) -> list[dict]:
    """
    The largest TLS (HTTPS) streams, with their server names.

    Args:
        streams: analysis.streams.
    Returns:
        At most MAX_TLS_STREAMS_IN_CONTEXT JSON-ready dicts, most bytes first.
    """
    if streams.empty:                       # no TCP at all, for example a capture of our UDP protocol
        return []
    tls = streams[streams["app_protocol"] == "TLS"]
    return [
        {"tcp_stream": int(stream["stream"]), "client": stream["client"], "server": stream["server"],
         "sni": stream["sni"], "packets": int(stream["packets"]), "bytes": int(stream["bytes"]),
         "first_frame": int(stream["first_frame"])}
        for _, stream in tls.sort_values("bytes", ascending=False)
                            .head(MAX_TLS_STREAMS_IN_CONTEXT).iterrows()
    ]


def _marked_rows(run: transport.Run) -> pd.DataFrame:
    """
    The rows of the timeline that the model should know about.

    Args:
        run: the connection.
    Returns:
        Every row with a mark. In a long run every loss causes many duplicate ACKs and
        gaps, so only the losses, the timeouts and the retransmissions stay.
    """
    timeline = transport.timeline(run)
    marked = timeline[timeline["marks"] != ""]
    if len(marked) > MAX_RUN_EVENTS_IN_CONTEXT:
        marked = marked[(marked["source"] == "log") | marked["marks"].str.contains(transport.RETRANSMISSION)]
    return marked


def describe_run(run: transport.Run, capture_start: float) -> dict:
    """
    One connection of our reliable UDP protocol (V3), as the Transport tab shows it.

    Args:
        run: the connection.
        capture_start: epoch time of the first packet, because the model counts from there.
    Returns:
        The settings and the numbers of the run, the answers of the automatic checks with
        their evidence, and the events: every loss, timeout and retransmission, and every
        other mark (duplicate ACK, gap) if there is room for all of them.
    """
    offset = run.start - capture_start
    frame_times = dict(zip(run.messages["frame"], run.messages["time"]))

    def moment(frame, time: float, what: str, **more) -> dict:
        """
        One frame, or one log event without a frame. A frame always has its own time. (The
        log knows when a message was sent, and the frame is there only after the delay.)

        Args:
            frame: the frame number, or None / NA for an event that is only in the log.
            time: seconds from the start of the run.
            what: what happened.
            more: other fields for the model.
        Returns:
            frame, time_s (seconds from the start of the capture), what, and the other fields.
        """
        frame = None if frame is None or pd.isna(frame) else int(frame)
        seconds = frame_times.get(frame, time) + offset
        return {"frame": frame, "time_s": round(float(seconds), 6), "what": what, **more}

    marked = _marked_rows(run)
    return {
        "client": run.client, "server": run.server, "connection": run.conn,
        "congestion_control": transport.algorithm(run),
        "settings": transport.conditions(run),
        "numbers": {name: round(value, 3) if isinstance(value, float) else value
                    for name, value in transport.summary(run).items()},
        "checks": [{"name": check.name, "status": check.status, "explanation": check.explanation,
                    "evidence": [moment(seen["frame"], seen["time"], seen["what"])
                                 for seen in check.evidence[:MAX_CHECK_EVIDENCE_IN_CONTEXT]]}
                   for check in run_checks(run)],
        "events_truncated": len(marked) > MAX_RUN_EVENTS_IN_CONTEXT,
        "events": [moment(event.frame, event.time, event.marks, type=event.type,
                       segment=None if pd.isna(event.seq) else f"M{event.seq}")
                   for event in marked.head(MAX_RUN_EVENTS_IN_CONTEXT).itertuples()],
    }


def build_context(analysis: CaptureAnalysis, selected_stream: int | None = None,
                  include_facts: bool = True) -> dict:
    """
    Everything the model is allowed to know about the capture.

    Args:
        analysis: the analysed capture.
        selected_stream: a TCP stream to describe in detail, or None.
        include_facts: add the facts pre-computed by Python.
    Returns:
        The JSON-ready context: the capture summary, HTTP transactions (at most
        MAX_TRANSACTIONS_IN_CONTEXT), TLS streams, and optionally
        precomputed_facts, selected_stream and reliable_udp_runs.
    """
    transactions = analysis.transactions
    context = {
        "capture_summary": _summary_for_context(analysis.summary),
        "http_transactions_truncated": len(transactions) > MAX_TRANSACTIONS_IN_CONTEXT,
        "http_transactions": [_transaction_for_context(transaction) for _, transaction
                              in transactions.head(MAX_TRANSACTIONS_IN_CONTEXT).iterrows()],
        "https_tls_streams": _tls_streams_for_context(analysis.streams),
    }
    if include_facts:
        context["precomputed_facts"] = compute_facts(analysis)
    if selected_stream is not None:
        context["selected_stream"] = describe_stream(analysis, selected_stream)
    if analysis.runs:
        start = analysis.packets["time"].iloc[0]
        context["reliable_udp_runs"] = [describe_run(run, start) for run in analysis.runs[:MAX_RUNS_IN_CONTEXT]]
    return context


# ---------------------------------------------------------------------------
# Calling Gemini and verifying the answer
# ---------------------------------------------------------------------------

@dataclass
class AiAnswer:
    """The model's answer, and what our code found when it checked the evidence."""
    answer: str
    evidence: list[dict] = field(default_factory=list)
    confidence: str = "low"
    caveats: str = ""
    raw_text: str = ""
    verification: list[dict] = field(default_factory=list)   # filled by verify_evidence
    warnings: list[str] = field(default_factory=list)


def build_prompt(question: str, context_json: str) -> str:
    """
    The context, the question, and the language of the answer.

    The language is written after the question, because a general rule in the system prompt
    was not enough: the model answered English questions in Hebrew.

    Args:
        question: the user's question.
        context_json: the context as JSON text.
    Returns:
        The text to send to the model.
    """
    if re.search(r"[\u0590-\u05FF]", question):
        language = "in Hebrew"
    else:
        language = "in the same language as the question, which is not Hebrew"
    return (f"CONTEXT (extracted from the capture):\n{context_json}\n\n"
            f"QUESTION:\n{question}\n\n"
            f"Write the answer, the descriptions and the caveats {language}.")


def ask_gemini(question: str, context: dict, api_key: str,
               model: str = DEFAULT_MODEL, mask_pii: bool = True) -> AiAnswer:
    """
    Send a question and the extracted context to Gemini.

    Args:
        question: the user's question.
        context: from build_context (the capture itself is never sent).
        api_key: the Gemini API key.
        model: the Gemini model name.
        mask_pii: mask e-mails and phone numbers in the context before sending.
    Returns:
        The parsed answer (see parse_model_reply).
    Raises:
        Any error of the Gemini client (rate limit, timeout, 503, unknown model).
    """
    from google import genai               # imported here so the dashboard works without it
    from google.genai import types

    context_json = json.dumps(context, ensure_ascii=False, default=str)
    if mask_pii:
        context_json = mask_personal_data(context_json)

    client = genai.Client(api_key=api_key,
                          http_options=types.HttpOptions(
                              timeout=REQUEST_TIMEOUT_S * 1000,
                              # Google often answers "503 overloaded" on the free
                              # tier; these fail fast, so retry up to 3 times with
                              # a short pause (1-3 s) before showing an error.
                              retry_options=types.HttpRetryOptions(
                                  attempts=4, initial_delay=1.0, max_delay=3.0)))
    response = client.models.generate_content(
        model=model,
        contents=build_prompt(question, context_json),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=0.0,                       # deterministic, factual answers
            response_mime_type="application/json",
        ),
    )
    return parse_model_reply(response.text or "")


def parse_model_reply(text: str) -> AiAnswer:
    """
    Parse the JSON returned by the model.

    Args:
        text: the model's reply (it may be wrapped in ```json fences).
    Returns:
        An AiAnswer; if the reply is not valid JSON, the raw text with a warning.
    """
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`").removeprefix("json").strip()
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        return AiAnswer(answer=text, raw_text=text,
                        warnings=["The model did not return valid JSON; showing raw text."])
    return AiAnswer(
        answer=str(data.get("answer", "")),
        evidence=[item for item in data.get("evidence", []) if isinstance(item, dict)],
        confidence=str(data.get("confidence", "low")).lower(),
        caveats=str(data.get("caveats", "") or ""),
        raw_text=text,
    )


def _log_events(analysis: CaptureAnalysis) -> list[tuple[float, str]]:
    """
    What happened in the runs of our protocol and has no frame: losses and timeouts.

    Args:
        analysis: the analysed capture.
    Returns:
        (seconds from the start of the capture, text) for every event.
    """
    events = []
    for run in analysis.runs[:MAX_RUNS_IN_CONTEXT]:
        offset = run.start - analysis.packets["time"].iloc[0]
        timeline = transport.timeline(run)
        events += [(float(event.time + offset), event.marks)
                   for event in timeline[timeline["frame"].isna()].itertuples()]
    return events


def _check_log_evidence(cited_time, log_events: list[tuple[float, str]]) -> dict:
    """
    Check evidence without a frame: a loss or a timeout, which only the log knows.

    Args:
        cited_time: the time the model gave. It is the only thing that identifies the event.
        log_events: the result of _log_events().
    Returns:
        A verification row, with the status "✅ verified in the log", NOT_CHECKED or "❌ invalid frame".
    """
    if cited_time is None:
        return {"frame": None, "status": NOT_CHECKED, "real_time_s": None, "real_info": ""}
    if isinstance(cited_time, (int, float)) and not isinstance(cited_time, bool) and log_events:
        time, what = min(log_events, key=lambda event: abs(event[0] - cited_time))
        if abs(time - cited_time) <= TIMESTAMP_TOLERANCE_S:
            return {"frame": None, "status": "✅ verified in the log",
                    "real_time_s": round(time, 6), "real_info": f"log  {what}"}
    return {"frame": None, "status": "❌ invalid frame", "real_time_s": None, "real_info": ""}


def _check_evidence(item: dict, packets: pd.DataFrame,
                    log_events: list[tuple[float, str]] | None) -> tuple[int | None, dict]:
    """
    Check one piece of evidence the model cited.

    Args:
        item: {"frame", "timestamp_s", "description"} from the model.
        packets: the packet table, indexed by frame number.
        log_events: the events that have no frame, from _log_events(). None for a capture
            without our protocol, where everything has a frame.
    Returns:
        (the cited frame number, or None if it is not a number;
         a verification row: frame, status, real_time_s, real_info).
        The status is "✅ verified", "✅ verified in the log", "⚠️ timestamp mismatch (...)",
        NOT_CHECKED, "❌ frame does not exist" or "❌ invalid frame".
    """
    if item.get("frame") is None and log_events is not None:
        return None, _check_log_evidence(item.get("timestamp_s"), log_events)
    try:
        frame = int(item.get("frame"))
    except (TypeError, ValueError):
        return None, {"frame": item.get("frame"), "status": "❌ invalid frame",
                      "real_time_s": None, "real_info": ""}
    if frame not in packets.index:
        return frame, {"frame": frame, "status": "❌ frame does not exist",
                       "real_time_s": None, "real_info": ""}
    packet = packets.loc[frame]
    status = "✅ verified"
    cited_time = item.get("timestamp_s")
    if isinstance(cited_time, (int, float)) and abs(cited_time - packet["rel_time"]) > TIMESTAMP_TOLERANCE_S:
        status = f"⚠️ timestamp mismatch (model said {cited_time})"
    return frame, {
        "frame": frame, "status": status,
        "real_time_s": round(float(packet["rel_time"]), 6),
        "real_info": f"{packet['protocol']}  {packet['src']} → {packet['dst']}  {packet['info']}",
    }


def verify_evidence(result: AiAnswer, analysis: CaptureAnalysis) -> AiAnswer:
    """
    Check the model's evidence against the real packet table, and against the logs.

    Args:
        result: the parsed answer (its verification and warnings are filled in).
        analysis: the analysed capture.
    Returns:
        The same answer, with one verification row per cited frame or log event, warnings, and
        confidence lowered to "low" if some evidence is invalid, and to "medium" at most
        if some of it could not be checked.

    Pseudocode:
        for every cited frame: does it exist? does the cited time match its real time?
        for every cited event without a frame: did the log write an event at this time?
        warn about frame numbers in the answer text that do not exist
        warn if there is no evidence at all
        if any evidence is invalid: warn and set confidence to "low"
    """
    packets = analysis.packets.set_index("frame")
    log_events = _log_events(analysis) if analysis.runs else None
    cited = set()
    for item in result.evidence:
        frame, verification = _check_evidence(item, packets, log_events)
        if frame is not None:
            cited.add(frame)
        result.verification.append(verification)

    mentioned = {int(number) for number in re.findall(r"(?i)frames?\s*#?\s*(\d+)", result.answer)}
    unknown = sorted(mentioned - cited - set(packets.index))
    if unknown:
        result.warnings.append(f"The answer mentions frames that do not exist: {unknown}")
    if not result.evidence:
        result.warnings.append("The model gave no evidence - treat the answer as unverified.")
    statuses = [row["status"] for row in result.verification]
    if any(status.startswith("❌") for status in statuses):
        result.warnings.append("Some cited evidence is invalid - the answer may be hallucinated.")
        result.confidence = "low"
    elif NOT_CHECKED in statuses:
        result.warnings.append("Some evidence has no frame and no time, so it was not checked.")
        if result.confidence == "high":
            result.confidence = "medium"
    return result


def get_api_key() -> str | None:
    """
    Read the Gemini key from the environment / .env file (never hard-coded).

    Returns:
        The key, or None if it is not there.
    """
    return os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
