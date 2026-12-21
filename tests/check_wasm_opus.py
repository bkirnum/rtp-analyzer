#!/usr/bin/env python3
"""Encode a short Opus tone, packetize it, and decode it in WebAssembly."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcap_helpers import ipv4_udp, pcap_from_frames, rtp_packet


def fail(message):
    print(message, file=sys.stderr)
    return 1


def ogg_packets(blob):
    packets = []
    partial = b""
    offset = 0
    while offset + 27 <= len(blob):
        if blob[offset:offset + 4] != b"OggS":
            return None
        nseg = blob[offset + 26]
        table = blob[offset + 27:offset + 27 + nseg]
        if len(table) != nseg:
            return None
        body = offset + 27 + nseg
        for size in table:
            end = body + size
            if end > len(blob):
                return None
            partial += blob[body:end]
            body = end
            if size < 255:
                packets.append(partial)
                partial = b""
        offset = body
    return packets


def tone_pcap(path, channels=1):
    with tempfile.TemporaryDirectory() as tmp:
        ogg = Path(tmp) / "tone.ogg"
        encoded = subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=0.4",
                "-c:a", "libopus", "-application", "audio", "-frame_duration", "20",
                "-ac", str(channels),
                str(ogg),
            ],
            check=False, capture_output=True, text=True,
        )
        if encoded.returncode != 0:
            raise RuntimeError(encoded.stderr or "ffmpeg could not encode opus")
        packets = ogg_packets(ogg.read_bytes())
    if not packets or len(packets) < 3:
        raise RuntimeError("ogg opus file had no audio packets")
    audio = [packet for packet in packets[2:] if packet and packet != b"OpusHead" and not packet.startswith(b"OpusTags")]
    if len(audio) < 10:
        raise RuntimeError("expected at least 10 opus frames, got %s" % len(audio))
    frames = [
        ipv4_udp("10.1.1.1", "10.2.2.2", 5004, 5006, rtp_packet(111, 1000 + i, 960 * i, 0x0A0B0C0D, payload))
        for i, payload in enumerate(audio)
    ]
    path.write_bytes(pcap_from_frames(frames))
    return len(audio)


def wav_samples(wav):
    if wav[:4] != b"RIFF" or wav[8:12] != b"WAVE":
        return None
    offset = 12
    rate = channels = None
    data = b""
    while offset + 8 <= len(wav):
        chunk = wav[offset:offset + 4]
        size = int.from_bytes(wav[offset + 4:offset + 8], "little")
        body = wav[offset + 8:offset + 8 + size]
        if chunk == b"fmt " and len(body) >= 16:
            rate = int.from_bytes(body[4:8], "little")
            channels = int.from_bytes(body[2:4], "little")
        elif chunk == b"data":
            data = body
        offset += 8 + size + (size & 1)
    return rate, channels, data


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_wasm_opus.py <rtp_detect.js>", file=sys.stderr)
        return 2
    wasm_js = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "tone.pcap"
        try:
            frames = tone_pcap(capture)
        except RuntimeError as error:
            return fail(str(error))
        key = "udp|10.1.1.1:5004|10.2.2.2:5006|0x0a0b0c0d"
        selection = root / "opus.json"
        selection.write_text(json.dumps({"streams": [{"key": key, "codec": "opus/48000"}]}))
        wasm = subprocess.run(
            ["node", "tests/wasm_process.js", wasm_js, str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if wasm.returncode != 0:
            return fail(wasm.stderr or wasm.stdout)
        document = json.loads(wasm.stdout)
        if document.get("error"):
            return fail(document["error"])
        streams = document["streams"]
        if len(streams) != 1:
            return fail("expected 1 stream, got %s" % len(streams))
        stream = streams[0]
        if stream.get("decode_status") != "ok":
            return fail("opus decode " + str(stream.get("decode_status")) + " " + str(stream.get("decode_message")))
        import base64
        parsed = wav_samples(base64.b64decode(stream["wav_base64"]))
        if not parsed or parsed[0] != 48000:
            return fail("opus wav is not 48000 Hz: " + str(parsed[:2] if parsed else None))
        rate, channels, data = parsed
        if channels != 1:
            return fail("opus wav channels %s, expected mono" % channels)
        samples = len(data) // (2 * channels)
        duration = samples / rate
        if not 0.2 <= duration <= 0.55:
            return fail("opus duration %s s from %s frames" % (duration, frames))
        peak = 0
        for i in range(0, len(data) - 1, 2):
            value = int.from_bytes(data[i:i + 2], "little", signed=True)
            peak = max(peak, abs(value))
        if peak < 1000:
            return fail("opus wav looks silent, peak %s" % peak)
        print("wasm opus decode ok duration %.3f peak %s" % (duration, peak))
        stereo_capture = root / "stereo.pcap"
        try:
            stereo_frames = tone_pcap(stereo_capture, 2)
        except RuntimeError as error:
            return fail(str(error))
        stereo_sel = root / "stereo.json"
        stereo_sel.write_text(json.dumps({"streams": [{"key": key, "codec": "opus/48000/2"}]}))
        stereo = subprocess.run(
            ["node", "tests/wasm_process.js", wasm_js, str(stereo_capture), str(stereo_sel)],
            check=False, capture_output=True, text=True,
        )
        if stereo.returncode != 0:
            return fail(stereo.stderr or stereo.stdout)
        stereo_doc = json.loads(stereo.stdout)
        if stereo_doc.get("error") or not stereo_doc.get("streams") or stereo_doc["streams"][0].get("decode_status") != "ok":
            message = stereo_doc.get("error")
            if not message and stereo_doc.get("streams"):
                message = stereo_doc["streams"][0].get("decode_message")
            return fail("stereo opus decode failed: " + str(message))
        stereo_wav = wav_samples(base64.b64decode(stereo_doc["streams"][0]["wav_base64"]))
        if not stereo_wav or stereo_wav[0] != 48000 or stereo_wav[1] != 1:
            return fail("stereo opus wav header: " + str(stereo_wav[:2] if stereo_wav else None))
        stereo_samples = len(stereo_wav[2]) // 2
        stereo_duration = stereo_samples / 48000
        expected = stereo_frames * 960
        if abs(stereo_samples - expected) > 960:
            return fail("stereo opus %s samples, expected about %s from timestamps" % (stereo_samples, expected))
        print("wasm opus stereo ok duration %.3f samples %s" % (stereo_duration, stereo_samples))
        evs = root / "evs.json"
        evs.write_text(json.dumps({"streams": [{"key": key, "codec": "EVS/16000"}]}))
        unsupported = subprocess.run(
            ["node", "tests/wasm_process.js", wasm_js, str(capture), str(evs)],
            check=False, capture_output=True, text=True,
        )
        if unsupported.returncode != 0:
            return fail(unsupported.stderr or unsupported.stdout)
        evs_doc = json.loads(unsupported.stdout)
        if evs_doc.get("error") or not evs_doc["streams"]:
            return fail("evs selection failed: " + str(evs_doc.get("error")))
        if evs_doc["streams"][0].get("decode_message") != "decoding not supported yet":
            return fail("evs message: " + str(evs_doc["streams"][0].get("decode_message")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
