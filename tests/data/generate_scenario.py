#!/usr/bin/env python3
"""Turn a scenario file into a pcap, a matching SDP, and expected detect metrics.

The scenario names the traffic. tests/data/synthetic_call.json holds the
capture file name, the stream keys, and the ports. Output bytes depend only
on the scenario and the seed.

    python3 tests/data/generate_scenario.py tests/data/scenarios/pcmu_clean.json --out DIR

Scenario JSON:

    {
      "name": "pcmu_clean",          # key under synthetic_call.json "scenarios"
      "description": "why this exists",
      "seed": 1,                     # positive integer; --seed overrides it
      "epoch_us": 1700000000000000,  # first SIP packet, or the first RTP packet
      "sdp": false,                  # true embeds the SDP in a SIP INVITE
      "streams": [
        {
          "key": "audio",            # name in the scenario's manifest keys
          "media": "audio",          # or "video"; selects the port group
          "codec": "PCMU",           # rtpmap encoding name
          "clock_rate": 8000,
          "channels": 2,             # optional; the rtpmap's third field
          "payload_type": 0,
          "packets": 10,
          "ptime_us": 20000,
          "timestamp_step": 160,
          "payload_bytes": 160,
          "seq_start": 1000,
          "drop": [4, 11],           # optional indexes left out of the capture
          "payload": "opaque",       # or opus, opus_dtx, opus_fec, cn
          "fmtp": "useinbandfec=1",  # optional a=fmtp text for this payload type
          "formats": [],             # extra payload types on the same stream
          "segments": [],            # optional uneven schedule; replaces packets
          "rtcp_sr": false           # one sender report after an even run
        }
      ]
    }

Without SDP, every payload type has to be a static audio mapping (PCMU,
PCMA, G722, CN) at that type's clock. Opus and telephone-event set "sdp"
so the analyzer reads the rtpmap. "drop" is a hole in the sequence number
space. "segments" is the uneven schedule: a hold of several frame slots
jumps the timestamp without skipping a sequence number (Opus DTX, comfort
noise), and a telephone-event segment is RFC 4733. An even run still uses
"packets". The opaque payload is bytes from the seed. Opus, CN, and
telephone-event payloads are the phase 1 shapes in scenario_writer.

The expected file's "detect" object is the rtp_detect --json metrics for
this capture: file counts and one candidate per stream. Floats are written
at six decimal places. The copies under tests/data/scenarios/ are committed;
pass --update to regenerate one on purpose. The test fails if a fresh
generation does not match the committed file.
"""

import argparse
import json
import re
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent))
import scenario_writer as packets  # noqa: E402


MANIFEST_PATH = Path(__file__).with_name("synthetic_call.json")
SCENARIO_DIR = Path(__file__).with_name("scenarios")
SIP_PORT = 5060
# Gap between the INVITE and the first media timestamp, when SDP is embedded.
SIP_LEAD_US = 20_000
NTP_UNIX_OFFSET = 2_208_988_800
# Static audio types the detect table names. The clock is the RTP clock.
# G722 stays at 8000 Hz here: the 16000 Hz figure is the audio sample rate.
STATIC_FORMATS = {
    0: ("PCMU", 8000),
    8: ("PCMA", 8000),
    9: ("G722", 8000),
    13: ("CN", 8000),
}
PAYLOAD_KINDS = ("opaque", "opus", "opus_dtx", "opus_fec", "cn")


def die(message):
    raise SystemExit(message)


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        die("%s is not valid JSON: %s" % (path, error))


def require_int(value, label, low, high=None):
    if isinstance(value, bool) or not isinstance(value, int):
        die("%s must be an integer" % label)
    if value < low or (high is not None and value > high):
        die("%s is out of range" % label)
    return value


def parse_key(value, label):
    parts = value.split("|")
    if len(parts) != 4 or parts[0] != "udp":
        die("%s must be udp|src:port|dst:port|0xssrc" % label)
    try:
        src_ip, src_port = parts[1].rsplit(":", 1)
        dst_ip, dst_port = parts[2].rsplit(":", 1)
        src_port = int(src_port)
        dst_port = int(dst_port)
        ssrc = int(parts[3], 16)
    except ValueError:
        die("%s is not a stream key" % label)
    text = "0x%08x" % ssrc
    if parts[3] != text:
        die("%s SSRC must be lowercase 0x and eight hex digits" % label)
    try:
        packets.require_documentation_ipv4(src_ip)
        packets.require_documentation_ipv4(dst_ip)
    except ValueError as error:
        die("%s: %s" % (label, error))
    src_port = require_int(src_port, label + " source port", 0, 65535)
    dst_port = require_int(dst_port, label + " destination port", 0, 65535)
    return {
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "ssrc": ssrc,
        "ssrc_text": text,
        "key": value,
    }


def manifest_entry(manifest, name):
    scenarios = manifest.get("scenarios")
    if not isinstance(scenarios, dict) or name not in scenarios:
        die("scenarios.%s is not in tests/data/synthetic_call.json" % name)
    entry = scenarios[name]
    if not isinstance(entry, dict):
        die("scenarios.%s is not an object" % name)
    path = entry.get("path")
    if not isinstance(path, str) or not path.endswith(".pcap") or "/" in path or "\\" in path:
        die("scenarios.%s path must be a pcap file name" % name)
    keys = entry.get("keys")
    if not isinstance(keys, dict) or not keys:
        die("scenarios.%s needs keys" % name)
    ports = entry.get("ports")
    if not isinstance(ports, dict) or not ports:
        die("scenarios.%s needs ports" % name)
    return entry


def check_scenario(scenario):
    if not isinstance(scenario, dict):
        die("scenario must be a JSON object")
    fields = {
        "name", "description", "seed", "epoch_us", "sdp", "streams",
    }
    unknown = set(scenario) - fields
    if unknown:
        die("scenario has unknown fields: %s" % ", ".join(sorted(unknown)))
    for name in fields:
        if name not in scenario:
            die("scenario is missing %s" % name)
    if not isinstance(scenario["name"], str) or not scenario["name"]:
        die("scenario name must be a non-empty string")
    if not isinstance(scenario["description"], str) or not scenario["description"]:
        die("scenario description must be a non-empty string")
    require_int(scenario["seed"], "seed", 1)
    require_int(scenario["epoch_us"], "epoch_us", 0)
    if not isinstance(scenario["sdp"], bool):
        die("sdp must be a boolean")
    streams = scenario["streams"]
    if not isinstance(streams, list) or not streams:
        die("scenario needs at least one stream")
    return streams


def check_encoding(value, label):
    if not isinstance(value, str) or not value or "/" in value or not value.isascii():
        die("%s must be an rtpmap encoding name" % label)
    return value


def check_format(fmt, label):
    if not isinstance(fmt, dict):
        die("%s must be an object" % label)
    unknown = set(fmt) - {"payload_type", "codec", "clock_rate", "channels", "fmtp"}
    if unknown:
        die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
    for name in ("payload_type", "codec", "clock_rate"):
        if name not in fmt:
            die("%s is missing %s" % (label, name))
    payload_type = require_int(fmt["payload_type"], label + " payload_type", 0, 127)
    codec = check_encoding(fmt["codec"], label + " codec")
    clock_rate = require_int(fmt["clock_rate"], label + " clock_rate", 1)
    channels = fmt.get("channels")
    if channels is not None:
        require_int(channels, label + " channels", 1, 255)
    fmtp = fmt.get("fmtp", "")
    if not isinstance(fmtp, str) or "\n" in fmtp or "\r" in fmtp:
        die("%s fmtp must be one line of text" % label)
    return {
        "payload_type": payload_type,
        "codec": codec,
        "clock_rate": clock_rate,
        "channels": channels,
        "fmtp": fmtp,
    }


def check_g722_step(fmt, ptime_us, timestamp_step, label):
    """G.722's RTP clock is 8000 Hz. 20 ms is 160 timestamp units, not 320 samples."""
    if fmt["codec"] != "G722":
        return
    if fmt["clock_rate"] != 8000:
        die("%s G.722 RTP clock is 8000 Hz, not the 16000 Hz audio sample rate" % label)
    if timestamp_step * 1_000_000 != ptime_us * 8000:
        die(
            "%s G.722 timestamp follows the 8000 Hz RTP clock: "
            "20 ms advances it by 160, not by the 320 audio samples" % label
        )


def static_format(fmt):
    return (
        STATIC_FORMATS.get(fmt["payload_type"]) == (fmt["codec"], fmt["clock_rate"])
        and fmt["channels"] is None
        and not fmt["fmtp"]
    )


def check_segment(segment, index, label_prefix):
    label = "%s.segments[%d]" % (label_prefix, index)
    if not isinstance(segment, dict):
        die("%s must be an object" % label)
    kind = segment.get("type", "media")
    if kind == "telephone-event":
        fields = {
            "type", "event", "volume", "updates", "end_repeats",
            "ptime_us", "timestamp_step", "payload_type",
        }
        unknown = set(segment) - fields
        if unknown:
            die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
        for name in ("event", "volume", "updates", "end_repeats", "ptime_us", "timestamp_step", "payload_type"):
            if name not in segment:
                die("%s is missing %s" % (label, name))
        event = require_int(segment["event"], label + " event", 0, 255)
        volume = require_int(segment["volume"], label + " volume", 0, 63)
        updates = require_int(segment["updates"], label + " updates", 1, 1000)
        end_repeats = require_int(segment["end_repeats"], label + " end_repeats", 3, 3)
        ptime_us = require_int(segment["ptime_us"], label + " ptime_us", 1)
        timestamp_step = require_int(segment["timestamp_step"], label + " timestamp_step", 1)
        payload_type = require_int(segment["payload_type"], label + " payload_type", 0, 127)
        if updates * timestamp_step > 65535:
            die("%s duration exceeds 16 bits" % label)
        return {
            "type": "telephone-event",
            "event": event,
            "volume": volume,
            "updates": updates,
            "end_repeats": end_repeats,
            "ptime_us": ptime_us,
            "timestamp_step": timestamp_step,
            "payload_type": payload_type,
        }
    if kind != "media":
        die("%s type must be media or telephone-event" % label)
    fields = {
        "type", "count", "ptime_us", "timestamp_step", "payload_bytes",
        "payload", "payload_type", "hold_slots", "level",
    }
    unknown = set(segment) - fields
    if unknown:
        die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
    for name in ("count", "ptime_us", "timestamp_step", "payload_bytes"):
        if name not in segment:
            die("%s is missing %s" % (label, name))
    count = require_int(segment["count"], label + " count", 1, 100_000)
    ptime_us = require_int(segment["ptime_us"], label + " ptime_us", 1)
    timestamp_step = require_int(segment["timestamp_step"], label + " timestamp_step", 0)
    payload_bytes = require_int(segment["payload_bytes"], label + " payload_bytes", 1, 1200)
    payload = segment.get("payload", "opaque")
    if payload not in PAYLOAD_KINDS:
        die("%s payload must be one of %s" % (label, ", ".join(PAYLOAD_KINDS)))
    payload_type = segment.get("payload_type")
    if payload_type is not None:
        payload_type = require_int(payload_type, label + " payload_type", 0, 127)
    hold_slots = segment.get("hold_slots", 1)
    hold_slots = require_int(hold_slots, label + " hold_slots", 1, 10_000)
    level = segment.get("level")
    if payload == "cn":
        if level is None:
            die("%s comfort noise needs a level" % label)
        level = require_int(level, label + " level", 0, 127)
        if payload_bytes != 1:
            die("%s comfort noise payload is one byte" % label)
    elif level is not None:
        die("%s level is only for comfort noise" % label)
    if payload in ("opus", "opus_fec") and payload_bytes < 3:
        die("%s opus frame needs a TOC byte, a flag byte, and one frame byte" % label)
    if payload == "opus_dtx" and payload_bytes < 2:
        die("%s opus DTX packet needs a TOC byte and one frame byte" % label)
    return {
        "type": "media",
        "count": count,
        "ptime_us": ptime_us,
        "timestamp_step": timestamp_step,
        "payload_bytes": payload_bytes,
        "payload": payload,
        "payload_type": payload_type,
        "hold_slots": hold_slots,
        "level": level,
    }


def check_stream(stream, index, sdp):
    label = "streams[%d]" % index
    if not isinstance(stream, dict):
        die("%s must be an object" % label)
    fields = {
        "key", "media", "codec", "clock_rate", "channels", "payload_type",
        "packets", "ptime_us", "timestamp_step", "payload_bytes", "seq_start",
        "drop", "rtcp_sr", "payload", "fmtp", "formats", "segments",
    }
    unknown = set(stream) - fields
    if unknown:
        die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
    for name in ("key", "media", "codec", "clock_rate", "payload_type", "seq_start"):
        if name not in stream:
            die("%s is missing %s" % (label, name))
    if not isinstance(stream["key"], str) or not stream["key"]:
        die("%s key must name a manifest key" % label)
    if stream["media"] not in ("audio", "video"):
        die("%s media must be audio or video" % label)
    codec = check_encoding(stream["codec"], label + " codec")
    clock_rate = require_int(stream["clock_rate"], label + " clock_rate", 1)
    channels = stream.get("channels")
    if channels is not None:
        require_int(channels, label + " channels", 1, 255)
    payload_type = require_int(stream["payload_type"], label + " payload_type", 0, 127)
    seq_start = require_int(stream["seq_start"], label + " seq_start", 0, 65535)
    fmtp = stream.get("fmtp", "")
    if not isinstance(fmtp, str) or "\n" in fmtp or "\r" in fmtp:
        die("%s fmtp must be one line of text" % label)
    payload = stream.get("payload", "opaque")
    if payload not in PAYLOAD_KINDS:
        die("%s payload must be one of %s" % (label, ", ".join(PAYLOAD_KINDS)))
    raw_formats = stream.get("formats", [])
    if not isinstance(raw_formats, list):
        die("%s formats must be a list" % label)
    formats = [check_format(item, "%s.formats[%d]" % (label, i)) for i, item in enumerate(raw_formats)]
    primary = {
        "payload_type": payload_type,
        "codec": codec,
        "clock_rate": clock_rate,
        "channels": channels,
        "fmtp": fmtp,
    }
    format_list = [primary] + formats
    seen_pt = set()
    for fmt in format_list:
        if fmt["payload_type"] in seen_pt:
            die("%s repeats payload type %d" % (label, fmt["payload_type"]))
        seen_pt.add(fmt["payload_type"])
    raw_segments = stream.get("segments")
    segmented = raw_segments is not None
    if segmented:
        if not isinstance(raw_segments, list) or not raw_segments:
            die("%s segments must be a non-empty list" % label)
        if any(name in stream for name in ("packets", "ptime_us", "timestamp_step", "payload_bytes")):
            die("%s segments replace packets, ptime_us, timestamp_step, and payload_bytes" % label)
        segments = [check_segment(item, i, label) for i, item in enumerate(raw_segments)]
        packets = None
        ptime_us = None
        timestamp_step = None
        payload_bytes = None
    else:
        for name in ("packets", "ptime_us", "timestamp_step", "payload_bytes"):
            if name not in stream:
                die("%s is missing %s" % (label, name))
        packets = require_int(stream["packets"], label + " packets", 1, 100_000)
        ptime_us = require_int(stream["ptime_us"], label + " ptime_us", 1)
        timestamp_step = require_int(stream["timestamp_step"], label + " timestamp_step", 0)
        payload_bytes = require_int(stream["payload_bytes"], label + " payload_bytes", 1, 1200)
        segments = None
        check_g722_step(primary, ptime_us, timestamp_step, label)
        if payload == "cn" and payload_bytes != 1:
            die("%s comfort noise payload is one byte" % label)
        if payload in ("opus", "opus_fec") and payload_bytes < 3:
            die("%s opus frame needs a TOC byte, a flag byte, and one frame byte" % label)
        if payload == "opus_dtx" and payload_bytes < 2:
            die("%s opus DTX packet needs a TOC byte and one frame byte" % label)
    drop = stream.get("drop", [])
    if not isinstance(drop, list) or any(isinstance(item, bool) or not isinstance(item, int) for item in drop):
        die("%s drop must be a list of packet indexes" % label)
    if len(set(drop)) != len(drop) or any(item < 0 for item in drop):
        die("%s drop indexes must be unique and non-negative" % label)
    if not segmented:
        if any(item >= packets for item in drop):
            die("%s drop indexes must be unique and inside the stream" % label)
        if len(drop) >= packets:
            die("%s drops every packet" % label)
    rtcp_sr = stream.get("rtcp_sr", False)
    if not isinstance(rtcp_sr, bool):
        die("%s rtcp_sr must be a boolean" % label)
    if segmented and rtcp_sr:
        die("%s rtcp_sr is only implemented for an even packet run" % label)
    if not sdp:
        for fmt in format_list:
            if not static_format(fmt):
                die(
                    "%s without SDP, %s/%d payload type %d is not a static audio mapping"
                    % (label, fmt["codec"], fmt["clock_rate"], fmt["payload_type"])
                )
    return {
        "key": stream["key"],
        "media": stream["media"],
        "codec": codec,
        "clock_rate": clock_rate,
        "channels": channels,
        "payload_type": payload_type,
        "packets": packets,
        "ptime_us": ptime_us,
        "timestamp_step": timestamp_step,
        "payload_bytes": payload_bytes,
        "seq_start": seq_start,
        "drop": set(drop),
        "rtcp_sr": rtcp_sr,
        "payload": payload,
        "fmtp": fmtp,
        "format_list": format_list,
        "segments": segments,
    }


def port_pair(entry, group, label):
    value = entry["ports"].get(group)
    if not isinstance(value, list) or len(value) != 2 or any(isinstance(item, bool) or not isinstance(item, int) for item in value):
        die("%s must be two ports" % label)
    return value


class Lcg:
    """Numerical Recipes LCG. Same seed, same payload bytes."""

    def __init__(self, seed):
        self.state = seed & 0xFFFFFFFF

    def byte(self):
        self.state = (1664525 * self.state + 1013904223) & 0xFFFFFFFF
        return (self.state >> 24) & 0xFF


def fill_payload(rng, size):
    data = bytearray(rng.byte() for _ in range(size))
    # Keep the opaque payload from looking like a STUN cookie or a DTLS header
    # if a later phase inspects it. Detection classifies the RTP header, not
    # these bytes.
    if size >= 8 and data[4:8] == b"\x21\x12\xa4\x42":
        data[4] ^= 0xFF
    if size >= 3 and 20 <= data[0] <= 25 and data[1] == 0xFE and data[2] in (0xFF, 0xFD, 0xFC):
        data[0] ^= 0xFF
    return bytes(data)


def format_for(stream, payload_type):
    for fmt in stream["format_list"]:
        if fmt["payload_type"] == payload_type:
            return fmt
    die("payload type %d is not a format on %s" % (payload_type, stream["key"]))


def media_payload(rng, stream, kind, size, lbrr, level):
    stereo = stream["channels"] == 2
    if kind == "opaque":
        return fill_payload(rng, size)
    if kind in ("opus", "opus_fec"):
        body = fill_payload(rng, size - 2)
        return packets.opus_silk_20ms(stereo, body, lbrr=lbrr)
    if kind == "opus_dtx":
        extra = fill_payload(rng, size - 1)
        return packets.opus_dtx(stereo, extra)
    if kind == "cn":
        return packets.comfort_noise(level)
    die("unknown payload %s" % kind)


def make_item(stream, offset_us, seq, timestamp, payload, payload_type, marker):
    fmt = format_for(stream, payload_type)
    return {
        "ts_offset": offset_us,
        "seq": seq & 0xFFFF,
        "timestamp": timestamp & 0xFFFFFFFF,
        "payload": payload,
        "payload_type": payload_type,
        "marker": marker,
        "clock_rate": fmt["clock_rate"],
        "stream": stream,
    }


def expand_uniform(stream, rng):
    sent = []
    for index in range(stream["packets"]):
        if index in stream["drop"]:
            continue
        lbrr = stream["payload"] == "opus_fec" and index > 0 and (index - 1) in stream["drop"]
        payload = media_payload(rng, stream, stream["payload"], stream["payload_bytes"], lbrr, None)
        sent.append(make_item(
            stream,
            index * stream["ptime_us"],
            stream["seq_start"] + index,
            index * stream["timestamp_step"],
            payload,
            stream["payload_type"],
            False,
        ))
    return sent


def expand_segments(stream, rng):
    """Walk the schedule. A hold jumps time and the RTP timestamp together.

    Sequence numbers advance once per slot, including a dropped slot, and
    not at all for the frames a hold skips. That is DTX: the silence is not
    a loss. A telephone-event keeps one timestamp while its duration grows,
    then three end packets repeat the final duration. The next media
    timestamp is the end of the event.
    """
    items = []
    index = 0
    started = False
    last_us = 0
    next_media_ts = 0
    seq = stream["seq_start"]

    def take_slot(offset_us, timestamp, payload, payload_type, marker):
        nonlocal index, seq, started, last_us
        if index not in stream["drop"]:
            items.append(make_item(stream, offset_us, seq, timestamp, payload, payload_type, marker))
        last_us = offset_us
        seq = (seq + 1) & 0xFFFF
        index += 1
        started = True

    for segment in stream["segments"]:
        if segment["type"] == "telephone-event":
            ptime = segment["ptime_us"]
            step = segment["timestamp_step"]
            if not started:
                event_us = 0
                event_ts = 0
            else:
                event_us = last_us + ptime
                event_ts = next_media_ts
            duration = 0
            for update in range(segment["updates"]):
                duration += step
                payload = packets.telephone_event(segment["event"], False, segment["volume"], duration)
                take_slot(
                    event_us + update * ptime,
                    event_ts,
                    payload,
                    segment["payload_type"],
                    update == 0,
                )
            for repeat in range(segment["end_repeats"]):
                payload = packets.telephone_event(segment["event"], True, segment["volume"], duration)
                take_slot(
                    event_us + (segment["updates"] + repeat) * ptime,
                    event_ts,
                    payload,
                    segment["payload_type"],
                    False,
                )
            # The redundant end packets share the event timestamp. Media
            # resumes at the end of the event, one pacing interval after
            # the last of those packets.
            next_media_ts = (event_ts + duration) & 0xFFFFFFFF
            continue
        payload_type = stream["payload_type"] if segment["payload_type"] is None else segment["payload_type"]
        fmt = format_for(stream, payload_type)
        check_g722_step(fmt, segment["ptime_us"], segment["timestamp_step"], stream["key"])
        ptime = segment["ptime_us"]
        step = segment["timestamp_step"]
        for number in range(segment["count"]):
            if not started:
                if segment["hold_slots"] != 1:
                    die("%s cannot start with a timestamp jump" % stream["key"])
                offset_us = 0
                timestamp = 0
            else:
                slots = segment["hold_slots"] if number == 0 else 1
                offset_us = last_us + slots * ptime
                timestamp = (next_media_ts + (slots - 1) * step) & 0xFFFFFFFF
            if index in stream["drop"]:
                last_us = offset_us
                next_media_ts = (timestamp + step) & 0xFFFFFFFF
                seq = (seq + 1) & 0xFFFF
                index += 1
                started = True
                continue
            lbrr = segment["payload"] == "opus_fec" and index > 0 and (index - 1) in stream["drop"]
            payload = media_payload(
                rng, stream, segment["payload"], segment["payload_bytes"], lbrr, segment["level"],
            )
            items.append(make_item(stream, offset_us, seq, timestamp, payload, payload_type, False))
            last_us = offset_us
            next_media_ts = (timestamp + step) & 0xFFFFFFFF
            seq = (seq + 1) & 0xFFFF
            index += 1
            started = True
    if stream["drop"] and (max(stream["drop"]) >= index or len(stream["drop"]) >= index):
        die("%s drop indexes must be inside the schedule and must leave a packet" % stream["key"])
    if not items:
        die("%s produced no packets" % stream["key"])
    return items


def render_sdp(streams, seed):
    endpoint = streams[0]["endpoint"]
    lines = [
        "v=0",
        "o=- %d 1 IN IP4 %s" % (seed, endpoint["src_ip"]),
        "s=synthetic",
        "c=IN IP4 %s" % endpoint["src_ip"],
        "t=0 0",
    ]
    for stream in streams:
        endpoint = stream["endpoint"]
        formats = stream["format_list"]
        offered = " ".join(str(fmt["payload_type"]) for fmt in formats)
        lines.append("m=%s %d RTP/AVP %s" % (stream["media"], endpoint["dst_port"], offered))
        for fmt in formats:
            mapping = "%s/%d" % (fmt["codec"], fmt["clock_rate"])
            if fmt["channels"] is not None:
                mapping += "/%d" % fmt["channels"]
            lines.append("a=rtpmap:%d %s" % (fmt["payload_type"], mapping))
            if fmt["fmtp"]:
                lines.append("a=fmtp:%d %s" % (fmt["payload_type"], fmt["fmtp"]))
        if stream["rtcp_sr"]:
            lines.append("a=rtcp:%d" % stream["rtcp_dst"])
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def render_sip(sdp, src_ip, name):
    body = sdp.decode("ascii")
    headers = [
        "INVITE sip:bob@example.invalid SIP/2.0",
        "Via: SIP/2.0/UDP %s:%d;branch=z9hG4bK%s" % (src_ip, SIP_PORT, name),
        "From: <sip:alice@example.com>;tag=1",
        "To: <sip:bob@example.invalid>",
        "Call-ID: %s@example.com" % name,
        "CSeq: 1 INVITE",
        "Content-Type: application/sdp",
        "Content-Length: %d" % len(sdp),
        "",
        body,
    ]
    return "\r\n".join(headers).encode("ascii")


def uint32_delta(curr, prev):
    curr &= 0xFFFFFFFF
    prev &= 0xFFFFFFFF
    if curr < 0x3FFFFFFF and prev > 0xBFFFFFFF:
        return curr + (0xFFFFFFFF - prev + 1)
    if prev < 0x3FFFFFFF and curr > 0xBFFFFFFF:
        return -(prev + (0xFFFFFFFF - curr + 1))
    diff = curr - prev
    if diff >= 2**31:
        diff -= 2**32
    return diff


def capture_seconds(timestamp_us):
    sec, usec = divmod(int(timestamp_us), 1_000_000)
    return sec + usec / 1_000_000.0


def sequence_metrics(seqs):
    """The sequence half of engine/detect.cpp note_sequence / finish_rtp."""
    state = {
        "have": False,
        "base": 0,
        "max_seq": 0,
        "cycles": 0,
        "unique": 0,
        "gaps": 0,
        "backward": 0,
        "seen": set(),
    }
    for seq in seqs:
        seq &= 0xFFFF
        if not state["have"]:
            state["have"] = True
            state["base"] = seq
            state["max_seq"] = seq
            state["unique"] = 1
            state["seen"].add(seq)
            continue
        forward = (seq - state["max_seq"]) & 0xFFFF
        if forward == 0:
            continue
        if forward < 0x8000:
            if seq < state["max_seq"]:
                state["cycles"] += 1
            if forward > 1:
                state["gaps"] += 1
            state["max_seq"] = seq
            extended = (state["cycles"] << 16) | seq
        else:
            state["backward"] += 1
            extended = (state["cycles"] << 16) | seq
            if extended > (state["cycles"] << 16) + state["max_seq"] and state["cycles"] > 0:
                extended -= 0x10000
        if extended not in state["seen"]:
            state["seen"].add(extended)
            state["unique"] += 1
    extended_max = (state["cycles"] << 16) | state["max_seq"]
    expected = extended_max - state["base"] + 1
    lost = expected - state["unique"] if expected > state["unique"] else 0
    return state["base"], state["max_seq"], state["gaps"], lost, state["backward"]


def jitter_seconds(sent):
    """RFC 3550 smoothing from engine/detect.cpp note_jitter.

    A packet whose clock differs from the clock already in use is ignored
    and does not move the previous arrival or timestamp. Returns the jitter
    and the clock that was used, or (None, 0) when jitter is not known.
    """
    if len(sent) < 2:
        return None, 0
    jitter = 0.0
    started = False
    prev_arrival = 0.0
    prev_ts = 0
    locked = 0
    for item in sent:
        clock = item["clock_rate"]
        arrival = capture_seconds(item["ts"])
        if clock <= 0:
            continue
        if locked and locked != clock:
            continue
        locked = clock
        if not started:
            started = True
            prev_arrival = arrival
            prev_ts = item["timestamp"]
            continue
        delta_arrival = arrival - prev_arrival
        delta_ts = uint32_delta(item["timestamp"], prev_ts) / float(clock)
        diff = delta_arrival - delta_ts
        jitter += (abs(diff) - jitter) / 16.0
        prev_arrival = arrival
        prev_ts = item["timestamp"]
    if not started:
        return None, 0
    return jitter, locked


def backward_timestamps(timestamps):
    if len(timestamps) < 2:
        return 0, 0
    steps = 0
    backward = 0
    for curr, prev in zip(timestamps[1:], timestamps):
        steps += 1
        if uint32_delta(curr, prev) < 0:
            backward += 1
    return steps, backward


def flag_names(packet_count, lost, backward_seq, ts_steps, backward_ts, payload_types):
    names = []
    # detect.cpp walks payload types in std::map order, which is the decimal
    # text, then adds the packet-count flags.
    for payload_type in sorted(payload_types, key=str):
        if 72 <= payload_type <= 76:
            names.append("rtcp_reserved_pt")
    if packet_count < 5:
        names.append("few_packets")
    if packet_count > 1 and backward_seq * 10 > (packet_count - 1) and backward_seq > 2:
        names.append("seq_non_monotonic")
    if packet_count >= 5 and lost > packet_count * 3:
        names.append("seq_erratic")
    if ts_steps > 0 and backward_ts * 10 > ts_steps and backward_ts > 2:
        names.append("ts_non_monotonic")
    return names


def describe_format(stream, fmt):
    codec = "%s/%d" % (fmt["codec"], fmt["clock_rate"])
    parameters = "" if fmt["channels"] is None else "%d" % fmt["channels"]
    source = "sdp" if stream["sdp"] else "static_pt"
    return codec, parameters, source


def candidate_for(stream, sent, rtcp_on_candidate):
    endpoint = stream["endpoint"]
    arrivals = [capture_seconds(item["ts"]) for item in sent]
    timestamps = [item["timestamp"] for item in sent]
    seq_first, seq_last, gaps, lost, backward_seq = sequence_metrics(item["seq"] for item in sent)
    ts_steps, backward_ts = backward_timestamps(timestamps)
    counts = {}
    for item in sent:
        counts[item["payload_type"]] = counts.get(item["payload_type"], 0) + 1
    best_pt = None
    best_count = 0
    tied = False
    for payload_type, count in counts.items():
        if count > best_count:
            best_pt = payload_type
            best_count = count
            tied = False
        elif count == best_count:
            tied = True
    if tied:
        die("%s has two payload types with the same packet count" % stream["key"])
    codec, parameters, source = describe_format(stream, format_for(stream, best_pt))
    jitter, jitter_clock = jitter_seconds(sent)
    clock_rate = jitter_clock if jitter is not None else format_for(stream, best_pt)["clock_rate"]
    flags = flag_names(len(sent), lost, backward_seq, ts_steps, backward_ts, list(counts))
    payload_types = []
    for payload_type in sorted(counts):
        row_codec, _row_parameters, row_source = describe_format(stream, format_for(stream, payload_type))
        payload_types.append({
            "codec": row_codec,
            "codec_source": row_source,
            "packets": counts[payload_type],
            "pt": payload_type,
        })
    return {
        "clock_rate": clock_rate,
        "codec": codec,
        "codec_source": source,
        "dst_ip": endpoint["dst_ip"],
        "dst_port": endpoint["dst_port"],
        "duration_seconds": arrivals[-1] - arrivals[0],
        "encoding_parameters": parameters,
        "first_timestamp": arrivals[0],
        "flags": flags,
        "jitter_seconds": jitter,
        "key": endpoint["key"],
        "kind": "rtp",
        "last_timestamp": arrivals[-1],
        "packet_count": len(sent),
        "packets_lost_estimate": lost,
        "payload_types": payload_types,
        "rtcp_packets": rtcp_on_candidate,
        "selected_by_default": not flags,
        "seq_first": seq_first,
        "seq_last": seq_last,
        "sequence_gaps": gaps,
        "src_ip": endpoint["src_ip"],
        "src_port": endpoint["src_port"],
        "ssrc": endpoint["ssrc_text"],
        "suspicious": bool(flags),
        "transport": "udp",
    }


def ntp_pair(timestamp_us):
    sec, usec = divmod(int(timestamp_us), 1_000_000)
    return sec + NTP_UNIX_OFFSET, (usec << 32) // 1_000_000


def build(scenario, entry, seed):
    raw_streams = check_scenario(scenario)
    streams = []
    seen_ports = {}
    seen_keys = set()
    rtcp_users = 0
    for index, raw in enumerate(raw_streams):
        stream = check_stream(raw, index, scenario["sdp"])
        if stream["key"] in seen_keys:
            die("streams[%d] repeats key %s" % (index, stream["key"]))
        seen_keys.add(stream["key"])
        key_text = entry["keys"].get(stream["key"])
        if not isinstance(key_text, str):
            die("scenarios.%s.keys.%s is missing" % (scenario["name"], stream["key"]))
        endpoint = parse_key(key_text, "scenarios.%s.keys.%s" % (scenario["name"], stream["key"]))
        media_ports = port_pair(entry, stream["media"], "scenarios.%s.ports.%s" % (scenario["name"], stream["media"]))
        if media_ports != [endpoint["src_port"], endpoint["dst_port"]]:
            die("scenarios.%s ports.%s disagree with %s" % (scenario["name"], stream["media"], stream["key"]))
        claim = (endpoint["dst_port"], stream["payload_type"])
        if claim in seen_ports:
            die("two streams use the same destination port and payload type")
        seen_ports[claim] = stream["key"]
        rtcp_src = rtcp_dst = None
        if stream["rtcp_sr"]:
            rtcp_users += 1
            rtcp_ports = port_pair(entry, "rtcp", "scenarios.%s.ports.rtcp" % scenario["name"])
            rtcp_src, rtcp_dst = rtcp_ports
        stream["endpoint"] = endpoint
        stream["sdp"] = scenario["sdp"]
        stream["rtcp_src"] = rtcp_src
        stream["rtcp_dst"] = rtcp_dst
        streams.append(stream)
    if rtcp_users > 1:
        die("phase 0 registers one RTCP port pair; only one stream can set rtcp_sr")

    rng = Lcg(seed)
    epoch = scenario["epoch_us"]
    lead = SIP_LEAD_US if scenario["sdp"] else 0
    sent_by_stream = []
    rtp_units = []
    for stream in streams:
        sent = expand_segments(stream, rng) if stream["segments"] is not None else expand_uniform(stream, rng)
        for item in sent:
            item["ts"] = epoch + lead + item["ts_offset"]
            rtp_units.append(item)
        sent_by_stream.append(sent)

    sdp = render_sdp(streams, seed)
    units = []
    if scenario["sdp"]:
        first = streams[0]["endpoint"]
        sip = render_sip(sdp, first["src_ip"], scenario["name"])
        units.append({
            "ts": epoch,
            "tie": 0,
            "src": first["src_ip"],
            "dst": first["dst_ip"],
            "sport": SIP_PORT,
            "dport": SIP_PORT,
            "payload": sip,
        })
    for item in rtp_units:
        endpoint = item["stream"]["endpoint"]
        units.append({
            "ts": item["ts"],
            "tie": 1,
            "src": endpoint["src_ip"],
            "dst": endpoint["dst_ip"],
            "sport": endpoint["src_port"],
            "dport": endpoint["dst_port"],
            "payload": packets.rtp(
                item["payload_type"],
                item["seq"],
                item["timestamp"],
                endpoint["ssrc"],
                item["payload"],
                marker=item["marker"],
            ),
        })
    rtcp_count = 0
    for stream in streams:
        if not stream["rtcp_sr"]:
            continue
        endpoint = stream["endpoint"]
        sr_ts = epoch + lead + stream["packets"] * stream["ptime_us"]
        # The report is one pacing interval after the last media slot. Its RTP
        # timestamp is that send time, not the last packet that survived loss.
        elapsed = sr_ts - epoch - lead
        slots = elapsed // stream["ptime_us"]
        rtp_timestamp = (slots * stream["timestamp_step"]) & 0xFFFFFFFF
        ntp_sec, ntp_frac = ntp_pair(sr_ts)
        report = packets.rtcp_sender_report(
            endpoint["ssrc"],
            ntp_sec,
            ntp_frac,
            rtp_timestamp,
            stream["packets"],
            stream["packets"] * stream["payload_bytes"],
        )
        units.append({
            "ts": sr_ts,
            "tie": 2,
            "src": endpoint["src_ip"],
            "dst": endpoint["dst_ip"],
            "sport": stream["rtcp_src"],
            "dport": stream["rtcp_dst"],
            "payload": report,
        })
        rtcp_count += 1

    units.sort(key=lambda unit: (unit["ts"], unit["tie"], unit["sport"], unit["dport"]))
    frames = []
    for index, unit in enumerate(units, start=1):
        frames.append((
            unit["ts"],
            packets.ethernet_ipv4_udp(
                unit["src"], unit["dst"], unit["sport"], unit["dport"], unit["payload"], index & 0xFFFF,
            ),
        ))
    pcap = packets.classic_pcap(frames)

    candidates = []
    for stream, sent in zip(streams, sent_by_stream):
        endpoint = stream["endpoint"]
        on_candidate = 0
        if stream["rtcp_sr"]:
            media = (endpoint["src_ip"], endpoint["src_port"], endpoint["dst_ip"], endpoint["dst_port"])
            reverse = (endpoint["dst_ip"], endpoint["dst_port"], endpoint["src_ip"], endpoint["src_port"])
            report_flow = (endpoint["src_ip"], stream["rtcp_src"], endpoint["dst_ip"], stream["rtcp_dst"])
            if report_flow in (media, reverse):
                on_candidate = 1
        candidates.append(candidate_for(stream, sent, on_candidate))
    candidates.sort(key=lambda row: (row["first_timestamp"], row["key"]))
    expected = {
        "detect": {
            "candidates": candidates,
            "dtls_packets": 0,
            "error": "",
            "packets_read": len(units),
            "rtcp_packets": rtcp_count,
            "rtp_packets": len(rtp_units),
            "sip_packets": 1 if scenario["sdp"] else 0,
            "stun_packets": 0,
        },
        "scenario": scenario["name"],
        "seed": seed,
    }
    return pcap, sdp, expected


def dump_expected(expected):
    """JSON with every float written at six decimal places.

    That is the precision rtp_detect prints. The committed expected files are
    this text. tests/check_scenarios.py fails when a regeneration differs.
    The assembled stream key is left out: it is the 5-tuple below, and the
    manifest scan allows that string only in tests/data/synthetic_call.json.
    """
    def mark(value):
        if isinstance(value, float):
            return "__float__" + ("%.6f" % value)
        if isinstance(value, dict):
            return {key: mark(item) for key, item in value.items() if key != "key"}
        if isinstance(value, list):
            return [mark(item) for item in value]
        return value

    text = json.dumps(mark(expected), indent=2, sort_keys=True, allow_nan=False)
    text = re.sub(r'"__float__(-?[0-9]+\.[0-9]{6})"', r"\1", text)
    return text + "\n"


def output_names(entry):
    pcap_name = Path(entry["path"]).name
    stem = Path(pcap_name).stem
    return pcap_name, stem + ".sdp", stem + ".expected.json"


def generate(scenario_path, seed=None):
    scenario_path = Path(scenario_path)
    scenario = load_json(scenario_path)
    if not isinstance(scenario, dict) or not isinstance(scenario.get("name"), str):
        die("%s needs a name" % scenario_path)
    manifest = load_json(MANIFEST_PATH)
    entry = manifest_entry(manifest, scenario["name"])
    used = scenario["seed"] if seed is None else seed
    require_int(used, "seed", 1)
    pcap, sdp, expected = build(scenario, entry, used)
    pcap_name, sdp_name, expected_name = output_names(entry)
    return {
        "pcap": pcap,
        "sdp": sdp,
        "expected": expected,
        "expected_text": dump_expected(expected),
        "pcap_name": pcap_name,
        "sdp_name": sdp_name,
        "expected_name": expected_name,
        "scenario": scenario,
    }


def write_output(generated, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / generated["pcap_name"]).write_bytes(generated["pcap"])
    (out_dir / generated["sdp_name"]).write_bytes(generated["sdp"])
    (out_dir / generated["expected_name"]).write_text(generated["expected_text"], encoding="utf-8")


def main(argv):
    parser = argparse.ArgumentParser(description="Build a synthetic capture from a scenario file.")
    parser.add_argument("scenario", help="scenario JSON, for example tests/data/scenarios/pcmu_clean.json")
    parser.add_argument("--out", required=True, help="directory for the pcap, SDP, and expected JSON")
    parser.add_argument("--seed", type=int, help="overrides the seed in the scenario file")
    parser.add_argument(
        "--update",
        action="store_true",
        help="also write the expected JSON next to the scenario file",
    )
    args = parser.parse_args(argv)
    generated = generate(args.scenario, args.seed)
    write_output(generated, args.out)
    if args.update:
        if args.seed is not None:
            die("--update uses the seed in the scenario file")
        dest = Path(args.scenario).resolve().parent / generated["expected_name"]
        dest.write_text(generated["expected_text"], encoding="utf-8")
        print("updated %s" % dest)
    print("wrote %s, %s, %s" % (generated["pcap_name"], generated["sdp_name"], generated["expected_name"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
