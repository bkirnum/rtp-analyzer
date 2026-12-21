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
PCMA, G722, CN) at that type's clock. Opus, telephone-event, and every
video codec set "sdp" so the analyzer reads the rtpmap. "drop" is a hole
in the sequence number space. "segments" is the uneven schedule: a hold
of several frame slots jumps the timestamp without skipping a sequence
number (Opus DTX, comfort noise), and a telephone-event segment is RFC
4733. An even run still uses "packets". The opaque payload is bytes from
the seed. Opus, CN, and telephone-event payloads are the phase 1 shapes
in scenario_writer.

A video stream sets "frames" instead of "packets". The clock is 90 kHz.
Each picture shares one RTP timestamp; "frame_us" and "timestamp_step"
advance together, so 25 fps is 40000 us and 3600 ticks. A picture is one
layer, or a "layers" list for VP9 SVC (those layers share the timestamp
and the PictureID). "max_packet_bytes" splits a layer across packets. The
marker bit is the last packet of a picture. For VP9 that is the last
packet of the highest spatial layer; E still ends each layer, and every
layer uses one flexible mode. "drop_frames" omits whole
pictures and still consumes their sequence numbers. "pli" sends one PSFB
PLI from the receiver on the scenario's RTCP ports after a dropped
picture, and a later picture is a key frame. Simulcast is several streams
on one video port with different SSRCs. The payload bytes still come from
the seed; the headers do not, so the detect metrics stay put when the seed
changes.

An even audio run may set "impairment". The transforms run after
packetization, in a fixed order, so a later scenario can stack them:
clock drift, timestamp jump, sequence wrap, SSRC change, random loss,
Gilbert-Elliott loss, duplication, reordering, then arrival jitter. Loss
and jitter draw from the seed inside the transform, not the payload seed,
so --seed still changes the capture without moving the detect metrics.
"from_mitigation" on an RTX, RED, ULPFEC, or FlexFEC stream emits one
repair packet per packet the primary's impairment removed. The primary's
impairment can change without a new transform.

An even run may set "padding". "probe" inserts a padding-only packet
after each media packet on the same sequence. "only" turns every packet
into a padding-only probe (the RTX bandwidth probes). "trailer" appends
a valid padding count to each media payload. "malformed" alternates a
zero count and a count larger than the payload. Padding runs after an
impairment and preserves sequence wrap and holes from loss or drop.
Unsupported stacks (such as probe with duplicate, mitigation repairing a
probe/only or SSRC-changing primary, or jitter wide enough to cross the
500 us probe/duplicate offset) are rejected.

The expected file's "detect" object is the rtp_detect --json metrics for
this capture: file counts and one candidate per stream. Floats are written
at six decimal places through dump_expected. The copies under
tests/data/scenarios/ are committed and also carry "process" metrics; pass
--update to regenerate detect metrics while preserving an existing "process"
block in canonical six-decimal format. The test fails if a committed file
drifts in metrics, schema, or formatting.
"""

import argparse
import json
import math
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
AUDIO_PAYLOADS = ("opaque", "opus", "opus_dtx", "opus_fec", "cn")
VIDEO_PAYLOADS = ("vp8", "vp9", "av1", "h264")
PACKAGING_PAYLOADS = ("rtx", "red", "ulpfec", "flexfec", "srtp")
PAYLOAD_KINDS = AUDIO_PAYLOADS + VIDEO_PAYLOADS + PACKAGING_PAYLOADS
EXTMAP = (
    (1, "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time"),
    (2, "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01"),
    (3, "urn:ietf:params:rtp-hdrext:sdes:mid"),
    (4, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"),
)
# 30 zero bytes, the AES-CM-128 + salt length. Not a key from a real call.
CRYPTO_INLINE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
# Two RFC 3849 addresses, 2001:db8::1 and 2001:db8::2. Together they are 32 bytes.
FINGERPRINT = (
    "2001:0DB8:0000:0000:0000:0000:0000:0001:"
    "2001:0DB8:0000:0000:0000:0000:0000:0002"
)
VIDEO_CLOCK = 90_000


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


def check_bool(value, label):
    if not isinstance(value, bool):
        die("%s must be a boolean" % label)
    return value


def check_layer(layer, label, payload):
    if not isinstance(layer, dict):
        die("%s must be an object" % label)
    if payload == "h264":
        kinds = ("idr", "single")
        allowed = {"kind", "bytes", "gap_us"}
    elif payload == "vp9":
        kinds = ("key", "delta")
        allowed = {
            "kind", "bytes", "gap_us", "spatial", "temporal", "flexible",
            "ss", "p_diff", "switch_up", "depends",
        }
    else:
        kinds = ("key", "delta")
        allowed = {"kind", "bytes", "gap_us"}
    unknown = set(layer) - allowed
    if unknown:
        die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
    if "kind" not in layer or "bytes" not in layer:
        die("%s needs kind and bytes" % label)
    if layer["kind"] not in kinds:
        die("%s kind must be one of %s" % (label, ", ".join(kinds)))
    size = require_int(layer["bytes"], label + " bytes", 1, 8000)
    gap = layer.get("gap_us")
    if gap is not None:
        gap = require_int(gap, label + " gap_us", 0, 1_000_000)
    spatial = temporal = 0
    flexible = False
    scalability = False
    p_diff = None
    switch_up = None
    depends = None
    if payload == "vp9":
        spatial = require_int(layer.get("spatial", 0), label + " spatial", 0, 7)
        temporal = require_int(layer.get("temporal", 0), label + " temporal", 0, 7)
        flexible = check_bool(layer.get("flexible", False), label + " flexible")
        scalability = check_bool(layer.get("ss", False), label + " ss")
        if scalability and layer["kind"] != "key":
            die("%s scalability structure goes on a key layer" % label)
        if "switch_up" in layer:
            switch_up = check_bool(layer["switch_up"], label + " switch_up")
        if "depends" in layer:
            depends = check_bool(layer["depends"], label + " depends")
        if flexible and layer["kind"] == "delta":
            if "p_diff" not in layer:
                die("%s flexible predicted layer needs p_diff" % label)
            p_diff = require_int(layer["p_diff"], label + " p_diff", 1, 127)
        elif "p_diff" in layer:
            die("%s p_diff is only for a flexible predicted layer" % label)
    return {
        "kind": layer["kind"],
        "bytes": size,
        "gap_us": gap,
        "spatial": spatial,
        "temporal": temporal,
        "flexible": flexible,
        "ss": scalability,
        "p_diff": p_diff,
        "switch_up": switch_up,
        "depends": depends,
    }


def check_picture(picture, index, payload):
    label = "frames[%d]" % index
    if not isinstance(picture, dict):
        die("%s must be an object" % label)
    if "layers" in picture:
        unknown = set(picture) - {"layers"}
        if unknown:
            die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
        if payload != "vp9":
            die("%s layers are the VP9 SVC form" % label)
        layers = picture["layers"]
        if not isinstance(layers, list) or len(layers) < 2:
            die("%s layers must list more than one spatial layer" % label)
        return [check_layer(item, "%s.layers[%d]" % (label, i), payload) for i, item in enumerate(layers)]
    return [check_layer(picture, label, payload)]


def check_pli(pli, label, picture_count):
    if not isinstance(pli, dict):
        die("%s must be an object" % label)
    unknown = set(pli) - {"after_frame", "delay_us", "sender_ssrc"}
    if unknown:
        die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
    for name in ("after_frame", "delay_us", "sender_ssrc"):
        if name not in pli:
            die("%s is missing %s" % (label, name))
    after = require_int(pli["after_frame"], label + " after_frame", 0, picture_count - 1)
    delay = require_int(pli["delay_us"], label + " delay_us", 1)
    sender = require_int(pli["sender_ssrc"], label + " sender_ssrc", 0, 0xFFFFFFFF)
    return {"after_frame": after, "delay_us": delay, "sender_ssrc": sender}


def check_spatial_sizes(value, label):
    if not isinstance(value, list) or len(value) < 2 or len(value) > 8:
        die("%s must list two to eight width/height pairs" % label)
    sizes = []
    for index, pair in enumerate(value):
        item = "%s[%d]" % (label, index)
        if not isinstance(pair, list) or len(pair) != 2:
            die("%s must be width and height" % item)
        width = require_int(pair[0], item + " width", 1, 65535)
        height = require_int(pair[1], item + " height", 1, 65535)
        sizes.append((width, height))
    return tuple(sizes)


def picture_group_for(layers):
    """L1T2 when any layer is temporal 1 or higher, otherwise one base picture."""
    if any(layer["temporal"] > 0 for layer in layers):
        return (
            {"temporal": 0, "switch_up": True, "p_diff": ()},
            {"temporal": 1, "switch_up": False, "p_diff": (1,)},
        )
    return ({"temporal": 0, "switch_up": True, "p_diff": ()},)


def check_padding(value, label, payload_bytes):
    """Padding on an even run. The kind decides which packets carry the P bit."""
    if not isinstance(value, dict):
        die("%s must be an object" % label)
    kind = value.get("kind")
    if kind not in ("probe", "only", "trailer", "malformed"):
        die("%s kind must be probe, only, trailer, or malformed" % label)
    allowed = {"kind", "bytes", "oversize"}
    unknown = set(value) - allowed
    if unknown:
        die("%s has unknown fields: %s" % (label, ", ".join(sorted(unknown))))
    spec = {"kind": kind, "bytes": 0, "oversize": 0}
    if kind == "malformed":
        if payload_bytes is None:
            die("%s malformed padding needs a fixed payload length" % label)
        over = require_int(value.get("oversize"), label + " oversize", 1, 255)
        if over <= payload_bytes + 1:
            die("%s oversize count has to be larger than the payload" % label)
        spec["oversize"] = over
    else:
        spec["bytes"] = require_int(value.get("bytes"), label + " bytes", 1, 255)
    return spec


def check_impairment(value, label, packets, ptime_us):
    """Composable transforms. Keys run in apply_impairments' fixed order."""
    if not isinstance(value, dict) or not value:
        die("%s must name at least one transform" % label)
    allowed = {
        "clock_drift", "timestamp_jump", "seq_wrap", "ssrc_change",
        "random_loss", "gilbert_elliott", "duplicate", "reorder", "jitter",
    }
    unknown = set(value) - allowed
    if unknown:
        die("%s has unknown transforms: %s" % (label, ", ".join(sorted(unknown))))
    spec = {}
    if "clock_drift" in value:
        item = value["clock_drift"]
        if not isinstance(item, dict):
            die("%s clock_drift must be an object" % label)
        spec["clock_drift"] = {"ppm": require_int(item.get("ppm"), label + " clock_drift.ppm", 1, 1_000_000)}
    if "timestamp_jump" in value:
        item = value["timestamp_jump"]
        if not isinstance(item, dict):
            die("%s timestamp_jump must be an object" % label)
        at = require_int(item.get("at_index"), label + " timestamp_jump.at_index", 1, packets - 1)
        delta = require_int(item.get("delta"), label + " timestamp_jump.delta", 1, 1_000_000_000)
        spec["timestamp_jump"] = {"at_index": at, "delta": delta}
    if "seq_wrap" in value:
        item = value["seq_wrap"]
        if not isinstance(item, dict):
            die("%s seq_wrap must be an object" % label)
        lead = require_int(item.get("lead"), label + " seq_wrap.lead", 1, packets - 1)
        spec["seq_wrap"] = {"lead": lead}
    if "ssrc_change" in value:
        item = value["ssrc_change"]
        if not isinstance(item, dict):
            die("%s ssrc_change must be an object" % label)
        at = require_int(item.get("at_index"), label + " ssrc_change.at_index", 1, packets - 1)
        ssrc = require_int(item.get("ssrc"), label + " ssrc_change.ssrc", 0, 0xFFFFFFFF)
        spec["ssrc_change"] = {"at_index": at, "ssrc": ssrc}
    if "random_loss" in value:
        item = value["random_loss"]
        if not isinstance(item, dict):
            die("%s random_loss must be an object" % label)
        spec["random_loss"] = {
            "seed": require_int(item.get("seed"), label + " random_loss.seed", 1),
            "probability_ppm": require_int(item.get("probability_ppm"), label + " random_loss.probability_ppm", 1, 999_999),
        }
    if "gilbert_elliott" in value:
        item = value["gilbert_elliott"]
        if not isinstance(item, dict):
            die("%s gilbert_elliott must be an object" % label)
        spec["gilbert_elliott"] = {
            "seed": require_int(item.get("seed"), label + " gilbert_elliott.seed", 1),
            "p_ppm": require_int(item.get("p_ppm"), label + " gilbert_elliott.p_ppm", 0, 1_000_000),
            "r_ppm": require_int(item.get("r_ppm"), label + " gilbert_elliott.r_ppm", 0, 1_000_000),
            "good_loss_ppm": require_int(item.get("good_loss_ppm"), label + " gilbert_elliott.good_loss_ppm", 0, 1_000_000),
            "bad_loss_ppm": require_int(item.get("bad_loss_ppm"), label + " gilbert_elliott.bad_loss_ppm", 0, 1_000_000),
        }
    if "duplicate" in value:
        item = value["duplicate"]
        if not isinstance(item, dict) or not isinstance(item.get("indexes"), list):
            die("%s duplicate.indexes must be a list" % label)
        indexes = []
        for entry in item["indexes"]:
            indexes.append(require_int(entry, label + " duplicate.indexes", 0, packets - 1))
        if not indexes or len(set(indexes)) != len(indexes):
            die("%s duplicate indexes must be unique" % label)
        spec["duplicate"] = {"indexes": indexes}
    if "reorder" in value:
        item = value["reorder"]
        if not isinstance(item, dict) or not isinstance(item.get("pairs"), list) or not item["pairs"]:
            die("%s reorder.pairs must be a non-empty list" % label)
        pairs = []
        for entry in item["pairs"]:
            if not isinstance(entry, list) or len(entry) != 2:
                die("%s reorder pair must be two indexes" % label)
            left = require_int(entry[0], label + " reorder.pairs", 0, packets - 1)
            right = require_int(entry[1], label + " reorder.pairs", 0, packets - 1)
            if left == right:
                die("%s reorder pair swaps an index with itself" % label)
            pairs.append((left, right))
        spec["reorder"] = {"pairs": pairs}
    if "jitter" in value:
        item = value["jitter"]
        if not isinstance(item, dict):
            die("%s jitter must be an object" % label)
        spread = require_int(item.get("spread_us"), label + " jitter.spread_us", 1, max(1, ptime_us // 2 - 1))
        spec["jitter"] = {
            "seed": require_int(item.get("seed"), label + " jitter.seed", 1),
            "spread_us": spread,
        }
    if "duplicate" in spec:
        if ptime_us <= 500:
            die("%s duplicate impairment needs ptime_us greater than 500" % label)
        if "jitter" in spec and spec["jitter"]["spread_us"] * 2 >= ptime_us - 500:
            die("%s duplicate and jitter need jitter.spread_us below (ptime_us - 500) / 2" % label)
    return spec


def check_stream(stream, index, sdp):
    label = "streams[%d]" % index
    if not isinstance(stream, dict):
        die("%s must be an object" % label)
    fields = {
        "key", "media", "codec", "clock_rate", "channels", "payload_type",
        "packets", "ptime_us", "timestamp_step", "payload_bytes", "seq_start",
        "drop", "rtcp_sr", "payload", "fmtp", "formats", "segments",
        "frames", "frame_us", "max_packet_bytes", "picture_id_start",
        "width", "height", "packet_gap_us", "drop_frames", "pli", "spatial_sizes",
        "extension", "mid", "rid", "rtcp_mux", "rr_ssrc", "proto",
        "crypto", "fingerprint", "associate", "group",
        "impairment", "from_mitigation", "padding",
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
    raw_frames = stream.get("frames")
    segmented = raw_segments is not None
    framed = raw_frames is not None
    if segmented and framed:
        die("%s cannot set both segments and frames" % label)
    if payload in VIDEO_PAYLOADS and not framed:
        die("%s video payload needs frames" % label)
    if framed and payload not in VIDEO_PAYLOADS:
        die("%s frames need a video payload" % label)
    from_mitigation = stream.get("from_mitigation", False)
    if not isinstance(from_mitigation, bool):
        die("%s from_mitigation must be a boolean" % label)
    if from_mitigation and payload not in ("rtx", "red", "ulpfec", "flexfec"):
        die("%s from_mitigation is RTX, RED, ULPFEC, or FlexFEC" % label)
    packets = ptime_us = timestamp_step = payload_bytes = None
    segments = None
    frames = None
    frame_us = None
    max_packet_bytes = None
    picture_id_start = None
    width = height = None
    packet_gap_us = 0
    spatial_sizes = ()
    picture_group = ()
    drop_frames = set()
    pli = None
    if framed:
        if stream["media"] != "video":
            die("%s frames are video" % label)
        if not isinstance(raw_frames, list) or not raw_frames:
            die("%s frames must be a non-empty list" % label)
        banned = ("packets", "ptime_us", "payload_bytes", "segments")
        if any(name in stream for name in banned):
            die("%s frames replace packets, ptime_us, payload_bytes, and segments" % label)
        if "frame_us" not in stream or "timestamp_step" not in stream or "max_packet_bytes" not in stream:
            die("%s frames need frame_us, timestamp_step, and max_packet_bytes" % label)
        frame_us = require_int(stream["frame_us"], label + " frame_us", 1)
        timestamp_step = require_int(stream["timestamp_step"], label + " timestamp_step", 1)
        max_packet_bytes = require_int(stream["max_packet_bytes"], label + " max_packet_bytes", 64, 1200)
        if clock_rate != VIDEO_CLOCK or timestamp_step * 1_000_000 != frame_us * VIDEO_CLOCK:
            die("%s video timestamp must follow the 90000 Hz clock" % label)
        if "packet_gap_us" in stream:
            packet_gap_us = require_int(stream["packet_gap_us"], label + " packet_gap_us", 0, 1_000_000)
        if payload in ("vp8", "vp9"):
            if "picture_id_start" not in stream or "width" not in stream or "height" not in stream:
                die("%s needs picture_id_start, width, and height" % label)
            picture_id_start = require_int(stream["picture_id_start"], label + " picture_id_start", 0, 0x7FFF)
            width = require_int(stream["width"], label + " width", 1, 0x3FFF if payload == "vp8" else 65535)
            height = require_int(stream["height"], label + " height", 1, 0x3FFF if payload == "vp8" else 65535)
        elif any(name in stream for name in ("picture_id_start", "width", "height", "spatial_sizes")):
            die("%s picture id and frame size belong on VP8 and VP9" % label)
        if "spatial_sizes" in stream:
            if payload != "vp9":
                die("%s spatial_sizes is the VP9 scalability structure" % label)
            spatial_sizes = check_spatial_sizes(stream["spatial_sizes"], label + " spatial_sizes")
        frames = [check_picture(item, i, payload) for i, item in enumerate(raw_frames)]
        flat = [layer for picture in frames for layer in picture]
        if payload == "h264":
            if not any(layer["kind"] == "idr" for layer in flat) or not any(layer["kind"] == "single" for layer in flat):
                die("%s needs an IDR access unit and a single NAL" % label)
            for layer in flat:
                if layer["kind"] == "single" and layer["bytes"] + 1 > max_packet_bytes:
                    die("%s single NAL has to fit in one packet" % label)
                if layer["kind"] == "idr" and layer["bytes"] <= max_packet_bytes - 2:
                    die("%s IDR slice has to fragment across FU-A packets" % label)
        else:
            if not any(layer["kind"] == "key" for layer in flat) or not any(layer["kind"] == "delta" for layer in flat):
                die("%s needs a key frame and a delta frame" % label)
        if payload == "vp9":
            if len({layer["flexible"] for layer in flat}) != 1:
                die("%s VP9 flexible mode must be the same on every layer" % label)
            if not any(layer["ss"] for layer in flat):
                die("%s needs a scalability structure on a key layer" % label)
            if len({layer["spatial"] for layer in flat}) < 2 or len({layer["temporal"] for layer in flat}) < 2:
                die("%s needs more than one spatial layer and more than one temporal layer" % label)
            picture_group = picture_group_for(flat)
            for layer in flat:
                if layer["spatial"] >= (len(spatial_sizes) if spatial_sizes else 1):
                    die("%s spatial layer is outside spatial_sizes" % label)
        raw_dropped = stream.get("drop_frames", [])
        if not isinstance(raw_dropped, list) or any(isinstance(item, bool) or not isinstance(item, int) for item in raw_dropped):
            die("%s drop_frames must be a list of picture indexes" % label)
        if len(set(raw_dropped)) != len(raw_dropped) or any(item < 0 or item >= len(frames) for item in raw_dropped):
            die("%s drop_frames indexes must be unique and inside the schedule" % label)
        if len(raw_dropped) >= len(frames):
            die("%s drops every picture" % label)
        drop_frames = set(raw_dropped)
        if stream.get("drop"):
            die("%s video loss is drop_frames, not packet indexes" % label)
        if "pli" in stream:
            pli = check_pli(stream["pli"], label + " pli", len(frames))
            if pli["after_frame"] not in drop_frames:
                die("%s PLI follows a dropped picture" % label)
            if pli["delay_us"] >= frame_us:
                die("%s PLI delay must fall before the next picture" % label)
            later = False
            for index in range(pli["after_frame"] + 1, len(frames)):
                if any(layer["kind"] in ("key", "idr") for layer in frames[index]):
                    later = True
            if not later:
                die("%s PLI must be followed by a key frame" % label)
        if any(len(picture) > 1 and any(layer["gap_us"] not in (None, 0) for layer in picture) for picture in frames):
            die("%s packet gap inside an SVC picture would interleave the layers" % label)
    elif segmented:
        if not isinstance(raw_segments, list) or not raw_segments:
            die("%s segments must be a non-empty list" % label)
        if any(name in stream for name in ("packets", "ptime_us", "timestamp_step", "payload_bytes")):
            die("%s segments replace packets, ptime_us, timestamp_step, and payload_bytes" % label)
        segments = [check_segment(item, i, label) for i, item in enumerate(raw_segments)]
    elif from_mitigation:
        if "packets" in stream or "payload_bytes" in stream or "drop" in stream:
            die("%s mitigation transform decides which packets are repaired" % label)
        for name in ("ptime_us", "timestamp_step"):
            if name not in stream:
                die("%s is missing %s" % (label, name))
        ptime_us = require_int(stream["ptime_us"], label + " ptime_us", 1)
        timestamp_step = require_int(stream["timestamp_step"], label + " timestamp_step", 0)
    else:
        for name in ("packets", "ptime_us", "timestamp_step", "payload_bytes"):
            if name not in stream:
                die("%s is missing %s" % (label, name))
        packets = require_int(stream["packets"], label + " packets", 1, 100_000)
        ptime_us = require_int(stream["ptime_us"], label + " ptime_us", 1)
        timestamp_step = require_int(stream["timestamp_step"], label + " timestamp_step", 0)
        payload_bytes = require_int(stream["payload_bytes"], label + " payload_bytes", 1, 1200)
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
    if from_mitigation:
        if drop:
            die("%s mitigation transform decides which packets are repaired" % label)
    elif not segmented and not framed:
        if any(item >= packets for item in drop):
            die("%s drop indexes must be unique and inside the stream" % label)
        if len(drop) >= packets:
            die("%s drops every packet" % label)
    if "impairment" in stream and (segmented or framed or from_mitigation):
        die("%s impairment is an even packet run" % label)
    impairment = check_impairment(
        stream.get("impairment"), label + " impairment", packets, ptime_us,
    ) if "impairment" in stream else None
    if impairment and drop:
        die("%s impairment replaces drop" % label)
    rtcp_sr = stream.get("rtcp_sr", False)
    if not isinstance(rtcp_sr, bool):
        die("%s rtcp_sr must be a boolean" % label)
    if (segmented or framed or from_mitigation) and rtcp_sr:
        die("%s rtcp_sr is only implemented for an even packet run" % label)
    extension = stream.get("extension")
    if extension is not None and extension not in ("one-byte", "two-byte"):
        die("%s extension must be one-byte or two-byte" % label)
    mid = stream.get("mid")
    rid = stream.get("rid")
    for name, value in (("mid", mid), ("rid", rid)):
        if value is None:
            continue
        if not isinstance(value, str) or not value.isascii() or not value or len(value) > 8:
            die("%s %s must be a short ASCII token" % (label, name))
    if extension == "two-byte" and (mid, rid) != ("v", "hi"):
        die("%s two-byte extension uses mid v and rid hi" % label)
    if extension == "one-byte" and mid != "a":
        die("%s one-byte extension uses mid a" % label)
    rtcp_mux = stream.get("rtcp_mux", False)
    if not isinstance(rtcp_mux, bool):
        die("%s rtcp_mux must be a boolean" % label)
    if rtcp_mux and rtcp_sr:
        die("%s rtcp_mux sends the reports on the media ports" % label)
    rr_ssrc = None
    if rtcp_mux:
        if "rr_ssrc" not in stream:
            die("%s rtcp_mux needs rr_ssrc" % label)
        rr_ssrc = require_int(stream["rr_ssrc"], label + " rr_ssrc", 0, 0xFFFFFFFF)
    proto = stream.get("proto", "RTP/AVP")
    if proto not in ("RTP/AVP", "RTP/SAVP"):
        die("%s proto must be RTP/AVP or RTP/SAVP" % label)
    crypto = stream.get("crypto", False)
    fingerprint = stream.get("fingerprint", False)
    if not isinstance(crypto, bool) or not isinstance(fingerprint, bool):
        die("%s crypto and fingerprint must be booleans" % label)
    if payload == "srtp" and proto != "RTP/SAVP":
        die("%s SRTP payload needs RTP/SAVP" % label)
    if (crypto or fingerprint) and proto != "RTP/SAVP":
        die("%s crypto and fingerprint belong on RTP/SAVP" % label)
    associate = stream.get("associate")
    if associate is not None and (not isinstance(associate, str) or not associate):
        die("%s associate must name another stream" % label)
    group = stream.get("group")
    if group is not None and group not in ("fid", "fec-fr"):
        die("%s group must be fid or fec-fr" % label)
    if group and not associate:
        die("%s group needs associate" % label)
    if from_mitigation and not associate:
        die("%s from_mitigation needs associate" % label)
    padding = None
    if "padding" in stream:
        if segmented or framed or from_mitigation:
            die("%s padding is an even packet run" % label)
        padding = check_padding(stream["padding"], label + " padding", payload_bytes)
        if padding["kind"] == "probe":
            if ptime_us <= 500:
                die("%s probe padding needs ptime_us greater than 500" % label)
            if impairment and "duplicate" in impairment:
                die("%s probe padding cannot stack with duplicate impairment" % label)
            if impairment and "jitter" in impairment and impairment["jitter"]["spread_us"] * 2 >= ptime_us - 500:
                die("%s probe padding needs jitter.spread_us below (ptime_us - 500) / 2" % label)
        if padding["kind"] == "malformed" and packets < 2:
            die("%s malformed padding needs at least two packets" % label)
    if payload in PACKAGING_PAYLOADS and (segmented or framed):
        die("%s %s uses an even packet run" % (label, payload))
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
        "frames": frames,
        "frame_us": frame_us,
        "max_packet_bytes": max_packet_bytes,
        "picture_id_start": picture_id_start,
        "width": width,
        "height": height,
        "packet_gap_us": packet_gap_us,
        "drop_frames": drop_frames,
        "pli": pli,
        "spatial_sizes": spatial_sizes,
        "picture_group": picture_group,
        "pli_offset": None,
        "extension": extension,
        "mid": mid,
        "rid": rid,
        "rtcp_mux": rtcp_mux,
        "rr_ssrc": rr_ssrc,
        "proto": proto,
        "crypto": crypto,
        "fingerprint": fingerprint,
        "associate": associate,
        "group": group,
        "protected_ssrc": None,
        "repaired_seq_start": None,
        "repaired_pt": None,
        "impairment": impairment,
        "from_mitigation": from_mitigation,
        "padding": padding,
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


def unit_ppm(rng):
    value = 0
    for _ in range(4):
        value = (value << 8) | rng.byte()
    return value % 1_000_000


def random_loss_indexes(count, seed, probability_ppm):
    """Independent drops. The seed belongs to the transform, not the payload."""
    rng = Lcg(seed)
    return [index for index in range(count) if unit_ppm(rng) < probability_ppm]


def gilbert_elliott_indexes(count, seed, p_ppm, r_ppm, good_loss_ppm, bad_loss_ppm):
    """Two-state loss. p enters the bad state, r leaves it.

    The packet is lost from the state it is in, then the state may change.
    A bad state with bad_loss_ppm of 1000000 is a Gilbert burst.
    """
    rng = Lcg(seed)
    bad = False
    dropped = []
    for index in range(count):
        if unit_ppm(rng) < (bad_loss_ppm if bad else good_loss_ppm):
            dropped.append(index)
        if unit_ppm(rng) < (r_ppm if bad else p_ppm):
            bad = not bad
    return dropped


def sequence_origin(stream):
    """First sequence number on the wire, honoring seq_wrap when present."""
    spec = stream.get("impairment") or {}
    if "seq_wrap" in spec:
        return (65536 - spec["seq_wrap"]["lead"]) & 0xFFFF
    return stream["seq_start"]


def sequence_stride(stream):
    """Wire sequence step per media packet: 2 with interleaved probes, else 1."""
    padding = stream.get("padding") or {}
    return 2 if padding.get("kind") == "probe" else 1


def apply_impairments(stream, items):
    """Header transforms, then a snapshot, then delivery transforms.

    The snapshot is what a mitigation repairs: sequence and timestamp after
    clock drift, jumps, wrap, and SSRC change, before loss and reordering.
    """
    spec = stream["impairment"]
    items = [dict(item) for item in items]
    if "clock_drift" in spec:
        ppm = spec["clock_drift"]["ppm"]
        step = stream["timestamp_step"]
        for item in items:
            item["timestamp"] = (item["index"] * step * (1_000_000 + ppm) // 1_000_000) & 0xFFFFFFFF
    if "timestamp_jump" in spec:
        jump = spec["timestamp_jump"]
        for item in items:
            if item["index"] >= jump["at_index"]:
                item["timestamp"] = (item["timestamp"] + jump["delta"]) & 0xFFFFFFFF
    if "seq_wrap" in spec:
        start = sequence_origin(stream)
        for item in items:
            item["seq"] = (start + item["index"]) & 0xFFFF
    if "ssrc_change" in spec:
        change = spec["ssrc_change"]
        if change["ssrc"] == stream["endpoint"]["ssrc"]:
            die("%s ssrc_change does not change the SSRC" % stream["key"])
        for item in items:
            if item["index"] >= change["at_index"]:
                item["ssrc"] = change["ssrc"]
    repair_source = [dict(item) for item in items]
    if "random_loss" in spec:
        loss = spec["random_loss"]
        dropped = set(random_loss_indexes(stream["packets"], loss["seed"], loss["probability_ppm"]))
        items = [item for item in items if item["index"] not in dropped]
    if "gilbert_elliott" in spec:
        loss = spec["gilbert_elliott"]
        dropped = set(gilbert_elliott_indexes(
            stream["packets"], loss["seed"], loss["p_ppm"], loss["r_ppm"],
            loss["good_loss_ppm"], loss["bad_loss_ppm"],
        ))
        items = [item for item in items if item["index"] not in dropped]
    if not items:
        die("%s impairment left no packets" % stream["key"])
    if "seq_wrap" in spec:
        origin = sequence_origin(stream)
        stride = sequence_stride(stream)
        wire_seqs = []
        for item in items:
            base = (origin + stride * item["index"]) & 0xFFFF
            wire_seqs.append(base)
            if stride == 2:
                wire_seqs.append((base + 1) & 0xFFFF)
        if not any(seq >= origin for seq in wire_seqs) or not any(seq < origin for seq in wire_seqs):
            die("%s impairment dropped every packet on one side of seq_wrap" % stream["key"])
    if "ssrc_change" in spec:
        surviving_ssrcs = {item.get("ssrc", stream["endpoint"]["ssrc"]) for item in items}
        if len(surviving_ssrcs) < 2:
            die("%s impairment dropped every packet on one side of ssrc_change" % stream["key"])
    if "duplicate" in spec:
        present = {item["index"] for item in items}
        extra = spec["duplicate"]["indexes"]
        if any(index not in present for index in extra):
            die("%s duplicate index was not delivered" % stream["key"])
        doubled = []
        for item in items:
            doubled.append(item)
            if item["index"] in extra:
                copy = dict(item)
                copy["ts_offset"] = item["ts_offset"] + 500
                doubled.append(copy)
        items = doubled
    if "reorder" in spec:
        slots = [item["ts_offset"] for item in items]
        for left, right in spec["reorder"]["pairs"]:
            if left >= len(items) or right >= len(items):
                die("%s reorder pair is outside the delivered packets" % stream["key"])
            items[left], items[right] = items[right], items[left]
        for item, slot in zip(items, slots):
            item["ts_offset"] = slot
    if "jitter" in spec:
        jitter = spec["jitter"]
        rng = Lcg(jitter["seed"])
        spread = jitter["spread_us"]
        for item in items:
            item["ts_offset"] += (rng.byte() - 128) * spread // 128
    return items, repair_source


def apply_padding(stream, items):
    """P-bit packets after the media schedule, preserving sequence origin and holes."""
    spec = stream["padding"]
    kind = spec["kind"]
    count = spec["bytes"]
    if kind == "probe":
        origin = sequence_origin(stream)
        out = []
        for item in items:
            base = (origin + 2 * item["index"]) & 0xFFFF
            media = dict(item)
            media["seq"] = base
            out.append(media)
            probe = dict(item)
            probe["seq"] = (base + 1) & 0xFFFF
            probe["ts_offset"] = item["ts_offset"] + 500
            probe["payload"] = bytes(count - 1) + bytes((count,))
            probe["padding_form"] = "probe"
            probe["marker"] = False
            out.append(probe)
        return out
    out = []
    for item in items:
        packet = dict(item)
        if kind == "only":
            packet["payload"] = bytes(count - 1) + bytes((count,))
            packet["padding_form"] = "probe"
        elif kind == "trailer":
            packet["payload"] = bytes(item["payload"]) + bytes(count - 1) + bytes((count,))
            packet["padding_form"] = "trailer"
        elif kind == "malformed":
            extra = 0 if item["index"] % 2 == 0 else spec["oversize"]
            packet["payload"] = bytes(item["payload"]) + bytes((extra,))
            packet["padding_form"] = "malformed"
        else:
            die("%s padding kind is not implemented" % stream["key"])
        out.append(packet)
    if kind == "malformed":
        has_zero = any(packet["payload"][-1] == 0 for packet in out)
        has_over = any(packet["payload"][-1] > len(packet["payload"]) for packet in out)
        if not has_zero or not has_over:
            die("%s malformed padding needs both zero and oversized packets after loss" % stream["key"])
    return out


def padding_totals(sent):
    media = probe = trailer = malformed = 0
    for item in sent:
        form = item.get("padding_form")
        body = item["payload"]
        if form == "probe":
            probe += len(body)
        elif form == "trailer":
            count = body[-1]
            media += len(body) - count
            trailer += count
        elif form == "malformed":
            malformed += 1
            media += len(body)
        else:
            media += len(body)
    return media, probe, trailer, malformed


def mitigation_items(primary, source, delivered, repair):
    """One repair packet for each primary packet the impairment removed."""
    kept = {item["index"] for item in delivered}
    lost = [item for item in source if item["index"] not in kept]
    items = []
    for number, src in enumerate(lost):
        kind = repair["payload"]
        if kind == "rtx":
            payload = packets.rtx_payload(src["seq"], src["payload"])
            timestamp = src["timestamp"]
        elif kind == "red":
            payload = packets.red_payload(primary["payload_type"], src["payload"], src["payload"], 0)
            timestamp = src["timestamp"]
        elif kind == "ulpfec":
            payload = packets.ulpfec_payload(src["seq"], src["payload"])
            timestamp = number * repair["timestamp_step"]
        elif kind == "flexfec":
            payload = packets.flexfec03_payload(primary["endpoint"]["ssrc"], src["seq"], src["payload"])
            timestamp = number * repair["timestamp_step"]
        else:
            die("%s cannot repair with %s" % (repair["key"], kind))
        item = make_item(
            repair,
            src["ts_offset"] + 1000,
            repair["seq_start"] + number,
            timestamp,
            payload,
            repair["payload_type"],
            False,
        )
        item["index"] = number
        items.append(item)
    return items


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
        payload = packaging_payload(rng, stream, index)
        if payload is None:
            payload = media_payload(rng, stream, stream["payload"], stream["payload_bytes"], lbrr, None)
        item = make_item(
            stream,
            index * stream["ptime_us"],
            stream["seq_start"] + index,
            index * stream["timestamp_step"],
            payload,
            stream["payload_type"],
            False,
        )
        item["ext_index"] = index
        item["index"] = index
        sent.append(item)
    return sent


def packaging_payload(rng, stream, index):
    kind = stream["payload"]
    if kind == "rtx":
        body = fill_payload(rng, stream["payload_bytes"])
        return packets.rtx_payload(stream["repaired_seq_start"] + index, body)
    if kind == "red":
        redundant = fill_payload(rng, stream["payload_bytes"])
        primary = fill_payload(rng, stream["payload_bytes"])
        return packets.red_payload(stream["repaired_pt"], redundant, primary, stream["timestamp_step"])
    if kind == "flexfec":
        repair = fill_payload(rng, stream["payload_bytes"])
        return packets.flexfec03_payload(stream["protected_ssrc"], stream["repaired_seq_start"] + index, repair)
    if kind == "srtp":
        return packets.srtp_payload(fill_payload(rng, stream["payload_bytes"]))
    return None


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


def layer_size(stream, layer):
    if stream["spatial_sizes"]:
        return stream["spatial_sizes"][layer["spatial"]]
    return stream["width"], stream["height"]


def layer_depends(layer):
    """D is set when this spatial layer uses the next-lower layer of the picture."""
    if layer["depends"] is not None:
        return layer["depends"]
    return layer["spatial"] > 0


def layer_non_ref(layer, layers):
    """Z means no higher spatial layer of this picture depends on this one."""
    return not any(
        other["spatial"] > layer["spatial"] and layer_depends(other) for other in layers
    )


def video_payloads(stream, layer, body, picture_id, tl0picidx, layers):
    kind = stream["payload"]
    limit = stream["max_packet_bytes"]
    width, height = layer_size(stream, layer)
    if kind == "vp8":
        return packets.vp8_packets(picture_id, layer["kind"] == "key", body, width, height, limit)
    if kind == "vp9":
        switch_up = layer["temporal"] == 0 if layer["switch_up"] is None else layer["switch_up"]
        depends = layer_depends(layer)
        return packets.vp9_packets(
            picture_id, layer["kind"] == "key", body, width, height, limit,
            layer["spatial"], layer["temporal"], layer["flexible"], switch_up, depends,
            tl0picidx, layer["p_diff"], layer["ss"], stream["spatial_sizes"], stream["picture_group"],
            layer_non_ref(layer, layers),
        )
    if kind == "av1":
        return packets.av1_packets(layer["kind"] == "key", body, limit)
    if kind == "h264":
        if layer["kind"] == "idr":
            return packets.h264_idr_access_unit(body, limit)
        return [packets.h264_single(body)]
    die("unknown video payload %s" % kind)


def expand_video(stream, rng):
    """One timestamp per picture. Packets of a picture share it.

    A dropped picture consumes sequence numbers and does not appear. The
    PictureID still advances, which is the id the sender assigned. VP9
    spatial layers of one picture share that id and that timestamp. The
    marker bit is the last packet of the picture: for VP9, the last packet
    of the highest spatial layer. E still ends every layer.
    """
    items = []
    seq = stream["seq_start"]
    tl0 = 0
    seen_tl0 = False
    split = False
    fu_split = False
    try:
        for picture_index, layers in enumerate(stream["frames"]):
            if any(layer["temporal"] == 0 for layer in layers):
                if seen_tl0:
                    tl0 = (tl0 + 1) & 0xFF
                seen_tl0 = True
            dropped = picture_index in stream["drop_frames"]
            offset_us = picture_index * stream["frame_us"]
            timestamp = (picture_index * stream["timestamp_step"]) & 0xFFFFFFFF
            picture_id = (stream["picture_id_start"] or 0) + picture_index
            if picture_id > 0x7FFF:
                die("%s PictureID does not fit in 15 bits" % stream["key"])
            last_offset = offset_us
            highest = max(layer["spatial"] for layer in layers)
            for layer in layers:
                body = fill_payload(rng, layer["bytes"])
                gap = stream["packet_gap_us"] if layer["gap_us"] is None else layer["gap_us"]
                payloads = video_payloads(stream, layer, body, picture_id, tl0, layers)
                if len(payloads) > 1:
                    split = True
                if stream["payload"] == "h264" and layer["kind"] == "idr" and len(payloads) >= 3:
                    fu_split = True
                # VP9 sets M only on the last packet of the highest spatial
                # layer. One-layer pictures are that layer.
                mark_layer = stream["payload"] != "vp9" or layer["spatial"] == highest
                for packet_index, payload in enumerate(payloads):
                    packet_offset = offset_us + packet_index * gap
                    last_offset = packet_offset
                    if not dropped:
                        items.append(make_item(
                            stream,
                            packet_offset,
                            seq,
                            timestamp,
                            payload,
                            stream["payload_type"],
                            mark_layer and packet_index == len(payloads) - 1,
                        ))
                    seq = (seq + 1) & 0xFFFF
            if picture_index + 1 < len(stream["frames"]) and last_offset >= (picture_index + 1) * stream["frame_us"]:
                die("%s packet gap runs into the next picture" % stream["key"])
    except ValueError as error:
        die("%s: %s" % (stream["key"], error))
    if not split:
        die("%s never splits a frame across packets" % stream["key"])
    if stream["payload"] == "h264" and not fu_split:
        die("%s IDR is not fragmented into FU-A packets" % stream["key"])
    if not items:
        die("%s produced no packets" % stream["key"])
    if stream["pli"]:
        stream["pli_offset"] = stream["pli"]["after_frame"] * stream["frame_us"] + stream["pli"]["delay_us"]
        if any(item["ts_offset"] == stream["pli_offset"] for item in items):
            die("%s PLI is at the same time as a media packet" % stream["key"])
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
    mids = []
    for stream in streams:
        if stream["mid"] and stream["mid"] not in mids:
            mids.append(stream["mid"])
    if len(mids) > 1:
        lines.append("a=group:BUNDLE %s" % " ".join(mids))
    groups = []
    for stream in streams:
        endpoint = stream["endpoint"]
        found = None
        for group in groups:
            if group["media"] == stream["media"] and group["port"] == endpoint["dst_port"]:
                found = group
                break
        if found is None:
            found = {
                "media": stream["media"],
                "port": endpoint["dst_port"],
                "formats": [],
                "rtcp": None,
                "proto": stream["proto"],
                "mids": [],
                "crypto": False,
                "fingerprint": False,
                "rtcp_mux": False,
                "extension": False,
                "ssrc_groups": [],
            }
            groups.append(found)
        if found["proto"] != stream["proto"]:
            die("streams on one m-line disagree about RTP/AVP and RTP/SAVP")
        if stream["mid"] and stream["mid"] not in found["mids"]:
            found["mids"].append(stream["mid"])
        found["crypto"] = found["crypto"] or stream["crypto"]
        found["fingerprint"] = found["fingerprint"] or stream["fingerprint"]
        found["rtcp_mux"] = found["rtcp_mux"] or stream["rtcp_mux"]
        found["extension"] = found["extension"] or bool(stream["extension"])
        if stream["group"]:
            found["ssrc_groups"].append((stream["group"], stream["protected_ssrc"], endpoint["ssrc"]))
        for fmt in stream["format_list"]:
            previous = None
            for item in found["formats"]:
                if item["payload_type"] == fmt["payload_type"]:
                    previous = item
                    break
            if previous is None:
                found["formats"].append(fmt)
            elif previous != fmt:
                die("simulcast streams on one port disagree about payload type %d" % fmt["payload_type"])
        if stream["rtcp_dst"] is not None:
            found["rtcp"] = stream["rtcp_dst"]
    for group in groups:
        offered = " ".join(str(fmt["payload_type"]) for fmt in group["formats"])
        lines.append("m=%s %d %s %s" % (group["media"], group["port"], group["proto"], offered))
        for fmt in group["formats"]:
            mapping = "%s/%d" % (fmt["codec"], fmt["clock_rate"])
            if fmt["channels"] is not None:
                mapping += "/%d" % fmt["channels"]
            lines.append("a=rtpmap:%d %s" % (fmt["payload_type"], mapping))
            if fmt["fmtp"]:
                lines.append("a=fmtp:%d %s" % (fmt["payload_type"], fmt["fmtp"]))
        for mid in group["mids"]:
            lines.append("a=mid:%s" % mid)
        if group["rtcp_mux"]:
            lines.append("a=rtcp-mux")
        if group["extension"]:
            for ext_id, uri in EXTMAP:
                lines.append("a=extmap:%d %s" % (ext_id, uri))
        for kind, primary, repair in group["ssrc_groups"]:
            lines.append("a=ssrc-group:%s %d %d" % (kind.upper() if kind == "fid" else "FEC-FR", primary, repair))
        if group["crypto"]:
            lines.append("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:%s" % CRYPTO_INLINE)
        if group["fingerprint"]:
            lines.append("a=fingerprint:sha-256 %s" % FINGERPRINT)
            lines.append("a=setup:actpass")
        if group["rtcp"] is not None:
            lines.append("a=rtcp:%d" % group["rtcp"])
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
        # Same exclusion as detect.cpp: padding-only probes are not jitter.
        if item.get("padding_form") == "probe":
            continue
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


def flag_names(packet_count, lost, backward_seq, ts_steps, backward_ts, payload_types, padding_malformed=False):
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
    if padding_malformed:
        names.append("padding_malformed")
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
    media_bytes, probe_bytes, padding_bytes, malformed = padding_totals(sent)
    flags = flag_names(
        len(sent), lost, backward_seq, ts_steps, backward_ts, list(counts), malformed > 0,
    )
    payload_types = []
    for payload_type in sorted(counts):
        row_codec, _row_parameters, row_source = describe_format(stream, format_for(stream, payload_type))
        payload_types.append({
            "codec": row_codec,
            "codec_source": row_source,
            "packets": counts[payload_type],
            "pt": payload_type,
        })
    row = {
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
    if probe_bytes or padding_bytes or malformed:
        duration = arrivals[-1] - arrivals[0]
        row["media_bytes"] = media_bytes
        row["padding_bytes"] = padding_bytes
        row["probe_bytes"] = probe_bytes
        row["media_bitrate_bps"] = (media_bytes * 8 / duration) if duration > 0 else 0.0
        row["probe_bitrate_bps"] = (probe_bytes * 8 / duration) if duration > 0 else 0.0
    return row


def candidates_for_sent(stream, sent, rtcp_on_candidate):
    """One detect candidate per SSRC. An SSRC change is a second candidate."""
    if not sent:
        return []
    groups = {}
    order = []
    for item in sent:
        ssrc = item.get("ssrc", stream["endpoint"]["ssrc"])
        if ssrc not in groups:
            groups[ssrc] = []
            order.append(ssrc)
        groups[ssrc].append(item)
    rows = []
    for ssrc in order:
        shadow = dict(stream)
        endpoint = dict(stream["endpoint"])
        endpoint["ssrc"] = ssrc
        endpoint["ssrc_text"] = "0x%08x" % ssrc
        shadow["endpoint"] = endpoint
        rows.append(candidate_for(
            shadow, groups[ssrc], rtcp_on_candidate if ssrc == stream["endpoint"]["ssrc"] else 0,
        ))
    return rows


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
        # Detect keys a stream by the 5-tuple, so simulcast is the same ports
        # and payload type with a different SSRC. The same 5-tuple would be
        # one candidate even when the payload types differ.
        claim = (
            endpoint["src_ip"], endpoint["src_port"], endpoint["dst_ip"], endpoint["dst_port"], endpoint["ssrc"],
        )
        if claim in seen_ports:
            die("two streams share a 5-tuple")
        seen_ports[claim] = stream["key"]
        rtcp_src = rtcp_dst = None
        if stream["rtcp_sr"] or stream["pli"]:
            rtcp_users += 1
            rtcp_ports = port_pair(entry, "rtcp", "scenarios.%s.ports.rtcp" % scenario["name"])
            rtcp_src, rtcp_dst = rtcp_ports
        if stream["pli"] and stream["pli"]["sender_ssrc"] == endpoint["ssrc"]:
            die("%s PLI sender SSRC is the media SSRC" % stream["key"])
        stream["endpoint"] = endpoint
        stream["sdp"] = scenario["sdp"]
        stream["rtcp_src"] = rtcp_src
        stream["rtcp_dst"] = rtcp_dst
        streams.append(stream)
    if rtcp_users > 1:
        die("the scenario entry has one RTCP port pair; only one stream can use it")
    if sum(1 for stream in streams if stream["rtcp_mux"]) > 1:
        die("one stream sends the muxed RTCP reports")
    by_key = {stream["key"]: stream for stream in streams}
    for stream in streams:
        if not stream["associate"]:
            continue
        other = by_key.get(stream["associate"])
        if other is None:
            die("%s associate %s is not a stream in this scenario" % (stream["key"], stream["associate"]))
        stream["protected_ssrc"] = other["endpoint"]["ssrc"]
        stream["repaired_seq_start"] = other["seq_start"]
        stream["repaired_pt"] = other["payload_type"]
    for stream in streams:
        if stream["rr_ssrc"] is not None and stream["rr_ssrc"] == stream["endpoint"]["ssrc"]:
            die("%s rr_ssrc is the media SSRC" % stream["key"])

    rng = Lcg(seed)
    epoch = scenario["epoch_us"]
    lead = SIP_LEAD_US if scenario["sdp"] else 0
    sent_by_stream = []
    rtp_units = []
    repair_source = {}
    for stream in streams:
        if stream["from_mitigation"]:
            sent_by_stream.append(None)
            continue
        if stream["frames"] is not None:
            sent = expand_video(stream, rng)
        elif stream["segments"] is not None:
            sent = expand_segments(stream, rng)
        else:
            sent = expand_uniform(stream, rng)
        if stream["impairment"]:
            sent, repair_source[stream["key"]] = apply_impairments(stream, sent)
        else:
            repair_source[stream["key"]] = sent
        if stream["padding"]:
            sent = apply_padding(stream, sent)
        for item in sent:
            item["ts"] = epoch + lead + item["ts_offset"]
            rtp_units.append(item)
        sent_by_stream.append(sent)
    for index, stream in enumerate(streams):
        if not stream["from_mitigation"]:
            continue
        primary = by_key[stream["associate"]]
        if primary["key"] not in repair_source:
            die("%s cannot repair another mitigation stream" % stream["key"])
        if not primary["impairment"]:
            die("%s mitigation needs an impaired primary" % stream["key"])
        if primary["padding"] and primary["padding"]["kind"] in ("probe", "only"):
            die(
                "%s mitigation cannot repair a primary stream with %s padding"
                % (stream["key"], primary["padding"]["kind"])
            )
        if "ssrc_change" in primary["impairment"]:
            die("%s mitigation cannot repair a primary stream with ssrc_change" % stream["key"])
        primary_sent = sent_by_stream[streams.index(primary)]
        sent = mitigation_items(primary, repair_source[primary["key"]], primary_sent, stream)
        for item in sent:
            item["ts"] = epoch + lead + item["ts_offset"]
            rtp_units.append(item)
        sent_by_stream[index] = sent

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
                item.get("ssrc", endpoint["ssrc"]),
                item["payload"],
                marker=item["marker"],
                padding=bool(item.get("padding_form")),
                extension=packets.packaging_extension(
                    item["stream"]["extension"],
                    item.get("ext_index", 0),
                    item["stream"]["mid"],
                    item["stream"]["rid"],
                    item.get("ext_index", 0) * item["stream"]["ptime_us"],
                ) if item["stream"]["extension"] else b"",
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
    for stream in streams:
        if not stream["pli"]:
            continue
        endpoint = stream["endpoint"]
        # The receiver sends the PLI. The RTCP ports are the reverse of the
        # sender report direction, and the media SSRC is the one that was lost.
        units.append({
            "ts": epoch + lead + stream["pli_offset"],
            "tie": 2,
            "src": endpoint["dst_ip"],
            "dst": endpoint["src_ip"],
            "sport": stream["rtcp_dst"],
            "dport": stream["rtcp_src"],
            "payload": packets.rtcp_pli(stream["pli"]["sender_ssrc"], endpoint["ssrc"]),
        })
        rtcp_count += 1
    for stream in streams:
        if not stream["rtcp_mux"]:
            continue
        endpoint = stream["endpoint"]
        sr_ts = epoch + lead + stream["packets"] * stream["ptime_us"]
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
            "sport": endpoint["src_port"],
            "dport": endpoint["dst_port"],
            "payload": report,
        })
        units.append({
            "ts": sr_ts + 1000,
            "tie": 2,
            "src": endpoint["dst_ip"],
            "dst": endpoint["src_ip"],
            "sport": endpoint["dst_port"],
            "dport": endpoint["src_port"],
            "payload": packets.rtcp_receiver_report(stream["rr_ssrc"]),
        })
        rtcp_count += 2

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
        if stream["rtcp_mux"]:
            on_candidate = 2
        elif stream["rtcp_sr"]:
            media = (endpoint["src_ip"], endpoint["src_port"], endpoint["dst_ip"], endpoint["dst_port"])
            reverse = (endpoint["dst_ip"], endpoint["dst_port"], endpoint["src_ip"], endpoint["src_port"])
            report_flow = (endpoint["src_ip"], stream["rtcp_src"], endpoint["dst_ip"], stream["rtcp_dst"])
            if report_flow in (media, reverse):
                on_candidate = 1
        candidates.extend(candidates_for_sent(stream, sent, on_candidate))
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

    That is the precision rtp_detect and stream_json print. The committed
    expected files are this text. tests/check_scenarios.py fails when a
    committed file differs from this format or from a fresh detect generation.
    The assembled stream key is left out: it is the 5-tuple below, and the
    manifest scan allows that string only in tests/data/synthetic_call.json.
    """
    def mark(value):
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("expected float must be finite: %r" % (value,))
            formatted = "%.6f" % value
            if formatted == "-0.000000":
                formatted = "0.000000"
            return "__float__" + formatted
        if isinstance(value, dict):
            return {key: mark(item) for key, item in value.items() if key != "key"}
        if isinstance(value, list):
            return [mark(item) for item in value]
        return value

    text = json.dumps(mark(expected), indent=2, sort_keys=True, allow_nan=False)
    text = re.sub(r'"__float__(-?[0-9]+\.[0-9]{6})"', r"\1", text)
    return text + "\n"


def merged_expected(expected, previous_path):
    """Format expected metrics, preserving an existing process block if present."""
    document = dict(expected)
    if previous_path.is_file():
        previous = load_json(previous_path)
        if isinstance(previous, dict) and isinstance(previous.get("process"), list):
            document["process"] = previous["process"]
    return dump_expected(document)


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
        dest.write_text(merged_expected(generated["expected"], dest), encoding="utf-8")
        print("updated %s" % dest)
    print("wrote %s, %s, %s" % (generated["pcap_name"], generated["sdp_name"], generated["expected_name"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
