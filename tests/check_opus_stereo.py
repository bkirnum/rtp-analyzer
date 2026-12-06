#!/usr/bin/env python3
"""Stereo Opus RTP decodes to mono PCM whose length matches the timestamps."""

import base64
import json
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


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


def pcap_packet(ts, frame):
    usec = int(round((ts - int(ts)) * 1_000_000))
    return struct.pack("<IIII", int(ts), usec, len(frame), len(frame)) + frame


def ipv4_udp(src, dst, sport, dport, payload):
    udp_len = 8 + len(payload)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + payload
    ip_len = 20 + len(udp)
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, 1, 0, 64, 17, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    words = struct.unpack(">10H", header)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, ip_len, 1, 0, 64, 17, checksum,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return bytes.fromhex("001122334455aabbccddeeff0800") + header + udp


def rtp(seq, timestamp, payload):
    return struct.pack(">BBHII", 0x80, 111, seq, timestamp, 0x0A0B0C0D) + payload


def stereo_pcap(path):
    with tempfile.TemporaryDirectory() as tmp:
        ogg = Path(tmp) / "tone.ogg"
        encoded = subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=0.4",
                "-c:a", "libopus", "-application", "audio", "-frame_duration", "20",
                "-ac", "2",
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
    # 20 ms frames. The RTP clock is 48 kHz, so each step is 960, not 960*channels.
    frames = []
    for i, payload in enumerate(audio):
        packet = ipv4_udp("10.1.1.1", "10.2.2.2", 5004, 5006, rtp(1000 + i, 960 * i, payload))
        frames.append(pcap_packet(1_700_000_000 + i * 0.02, packet))
    blob = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(frames)
    path.write_bytes(blob)
    return len(audio)


def wav_channels_and_samples(wav):
    if len(wav) < 44 or wav[0:4] != b"RIFF" or wav[8:12] != b"WAVE":
        return None
    channels = int.from_bytes(wav[22:24], "little")
    data_size = int.from_bytes(wav[40:44], "little")
    if channels < 1 or data_size % (2 * channels):
        return None
    return channels, data_size // (2 * channels)


def check_stream_json(stream_json, capture, key, frames):
    selection = capture.parent / "opus-json-select.json"
    selection.write_text(json.dumps({"streams": [{"key": key, "codec": "opus/48000/2"}]}))
    result = subprocess.run(
        [stream_json, str(capture), str(selection)],
        check=False, capture_output=True, text=True,
    )
    if result.returncode != 0:
        return fail(result.stderr or result.stdout)
    report = json.loads(result.stdout)
    streams = report.get("streams") or []
    if len(streams) != 1:
        return fail("stream_json streams %s" % len(streams))
    stream = streams[0]
    csv_name = stream.get("csv_name") or ""
    wav_name = stream.get("wav_name") or ""
    if not csv_name.endswith("opus-48000-1.csv"):
        return fail("browser csv is not labelled mono: " + csv_name)
    if not wav_name.endswith("opus-48000-1.wav"):
        return fail("browser wav is not labelled mono: " + wav_name)
    if stream.get("wav_channels") != 1:
        return fail("browser wav_channels %s" % stream.get("wav_channels"))
    parsed = wav_channels_and_samples(base64.b64decode(stream.get("wav_base64") or ""))
    if parsed is None:
        return fail("browser wav header is not PCM")
    channels, samples = parsed
    expected = frames * 960
    if channels != 1 or abs(samples - expected) > 960:
        return fail("browser wav channels %s samples %s, timestamps cover about %s" % (channels, samples, expected))
    print("opus stereo stream_json ok samples %s" % samples)
    return 0


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print("usage: check_opus_stereo.py <rtp_process> [stream_json]", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    stream_json = sys.argv[2] if len(sys.argv) == 3 else ""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "stereo.pcap"
        try:
            frames = stereo_pcap(capture)
        except RuntimeError as error:
            return fail(str(error))
        key = "udp|10.1.1.1:5004|10.2.2.2:5006|0x0a0b0c0d"
        selection = root / "opus.json"
        selection.write_text(json.dumps({"streams": [{"key": key, "codec": "opus/48000/2"}]}))
        out = root / "out"
        result = subprocess.run(
            [tool, "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail(result.stderr or result.stdout)
        if f"stream {key} ok" not in result.stdout:
            return fail(result.stdout or result.stderr)
        pcm = [path for path in out.iterdir() if path.name.endswith(".i16lin.pcm")]
        if len(pcm) != 1:
            return fail("expected one pcm, got " + " ".join(path.name for path in out.iterdir()))
        if not pcm[0].name.endswith("opus-48000-1.i16lin.pcm"):
            return fail("pcm is not labelled mono: " + pcm[0].name)
        data = pcm[0].read_bytes()
        if len(data) % 2:
            return fail("pcm length %s is not a whole number of samples" % len(data))
        samples = len(data) // 2
        expected = frames * 960
        if abs(samples - expected) > 960:
            return fail("decoded %s samples, timestamps cover about %s" % (samples, expected))
        peak = 0
        for i in range(0, len(data) - 1, 2):
            value = int.from_bytes(data[i:i + 2], "little", signed=True)
            peak = max(peak, abs(value))
        if peak < 1000:
            return fail("pcm looks silent, peak %s" % peak)
        print("opus stereo duration ok samples %s expected %s peak %s" % (samples, expected, peak))
        if stream_json:
            status = check_stream_json(stream_json, capture, key, frames)
            if status:
                return status
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
