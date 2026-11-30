#!/usr/bin/env python3
"""Charts follow a synthetic capture's CSV, and the CSV follows the RTP clock rules."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chart_fixture as fixture


ROOT = Path(__file__).resolve().parents[1]


def fail(message):
    print(message, file=sys.stderr)
    return 1


def close(actual, expected, tol=1.5e-6):
    return abs(actual - expected) <= tol


def run_node(args):
    return subprocess.run(["node", *args], check=False, capture_output=True, text=True)


def chart_model(csv_path, codec, media, clock):
    result = run_node([
        str(ROOT / "tests" / "check_charts.js"),
        "--model", str(csv_path),
        "--codec", codec,
        "--media", media,
        "--clock-rate", str(clock),
    ])
    if result.returncode != 0:
        raise RuntimeError(result.stderr or result.stdout)
    return json.loads(result.stdout)


def series(plot, name):
    for item in plot["series"]:
        if item["name"] == name:
            return item["points"]
    return []


def column(header, row, name):
    names = [cell.strip() for cell in header.split(",")]
    cells = [cell.strip() for cell in row.split(",")]
    return cells[names.index(name)]


def check_stream(csv_path, codec, media, clock, packets, seconds_per):
    expected = fixture.expected_rows(packets, seconds_per)
    lines = [line for line in csv_path.read_text().splitlines() if line.strip()]
    if len(lines) != len(expected) + 1:
        return "expected %s data rows in %s, got %s" % (len(expected), csv_path.name, len(lines) - 1)
    header = lines[0]
    for index, row in enumerate(expected):
        cells = lines[index + 1]
        capture = float(column(header, cells, "Network Time Normalized (s)"))
        rtp = float(column(header, cells, "RTP Time Normalized (s)"))
        gap = int(float(column(header, cells, "Sequence Gap")))
        if not close(capture, row["capture"]) or not close(rtp, row["rtp"]) or gap != row["gap"]:
            return "%s row %s capture %s rtp %s gap %s, expected %s %s %s" % (
                csv_path.name, index, capture, rtp, gap, row["capture"], row["rtp"], row["gap"])
    model = chart_model(csv_path, codec, media, clock)
    if model.get("error"):
        return model["error"]
    if abs(model["clockHz"] - round(1 / seconds_per)) > 1:
        return "%s clock %s, expected %s" % (codec, model["clockHz"], 1 / seconds_per)
    counts = fixture.sequence_counts(expected)
    got = model["charts"]["sequence-gaps"]["counts"]
    if got != counts:
        return "%s sequence counts %s, expected %s" % (codec, got, counts)
    rtp_points = series(model["charts"]["rtp-vs-capture"]["plots"][0], "RTP time")
    diff_points = series(model["charts"]["rtp-vs-capture"]["plots"][1], "Capture - RTP")
    if model["charts"]["rtp-vs-capture"]["plots"][0]["guides"][0]["type"] != "identity":
        return "missing y = x guide"
    for index, row in enumerate(expected):
        if not close(rtp_points[index]["y"], row["rtp"], 1e-5):
            return "chart rtp %s != %s" % (rtp_points[index]["y"], row["rtp"])
        diff_ms = (row["capture"] - row["rtp"]) * 1000
        if not close(diff_points[index]["y"], diff_ms, 1e-3):
            return "chart difference %s != %s" % (diff_points[index]["y"], diff_ms)
    return ""


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_chart_csv.py <rtp_process>", file=sys.stderr)
        return 2
    tool = sys.argv[1]
    unit = run_node([str(ROOT / "tests" / "check_charts.js")])
    if unit.returncode != 0:
        return fail(unit.stderr or unit.stdout)
    sys.stdout.write(unit.stdout)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "charts.pcap"
        capture.write_bytes(fixture.pcap_bytes(fixture.streams()))
        selection = root / "selection.json"
        selection.write_text(json.dumps(fixture.selection()))
        out = root / "out"
        out.mkdir()
        result = subprocess.run(
            [tool, "--select", str(selection), str(capture), "-o", str(out)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail(result.stderr or result.stdout)
        csvs = list(out.rglob("*.csv"))
        by_kind = {}
        for path in csvs:
            name = path.name.lower()
            if "pcmu" in name:
                by_kind["audio"] = path
            elif "opus" in name:
                by_kind["opus"] = path
            elif "h264" in name:
                by_kind["video"] = path
        if set(by_kind) != {"audio", "opus", "video"}:
            return fail("csv files: " + " ".join(path.name for path in csvs))

        checks = [
            ("audio", "PCMU/8000", "audio", 8000, fixture.audio_packets(), 1 / 8000),
            ("opus", "opus/48000/2", "audio", 48000, fixture.opus_packets(), 1 / 48000),
            ("video", "H264/90000", "video", 90000, fixture.video_packets(), 1 / 90000),
        ]
        for kind, codec, media, clock, packets, seconds_per in checks:
            message = check_stream(by_kind[kind], codec, media, clock, packets, seconds_per)
            if message:
                return fail(message)

        video = chart_model(by_kind["video"], "H264/90000", "video", 90000)
        frames = next(mode for mode in video["charts"]["jitter"]["modes"] if mode["id"] == "frames")
        arrival = series(frames["plots"][0], "Frame inter-arrival")
        expected = series(frames["plots"][0], "RTP frame interval")
        if len(arrival) != 3:
            return fail("expected 3 frame intervals, got %s" % len(arrival))
        # Last-packet times: 2 ms, 42 ms, 81 ms, 122 ms.
        want_arrival = [40, 39, 41]
        for got, want in zip(arrival, want_arrival):
            if not close(got["y"], want, 0.05):
                return fail("frame inter-arrival %s, expected about %s" % (got["y"], want))
        for point in expected:
            if not close(point["y"], 1000 / 30, 0.05):
                return fail("rtp frame interval %s" % point["y"])

        opus = chart_model(by_kind["opus"], "opus/48000/2", "audio", 2)
        if abs(opus["clockHz"] - 48000) > 1:
            return fail("opus chart clock %s" % opus["clockHz"])
        # Payload TOC 0x00 is SILK, NB, 8 kHz audio, 10 ms, mono. The RTP clock stays 48 kHz.
        if opus.get("opus") != {
            "mode": "SILK", "bandwidth": "NB", "sampleRateHz": 8000,
            "frameDurationMs": 10, "channels": 1,
        }:
            return fail("opus toc chart fields %s" % opus.get("opus"))
        audio = chart_model(by_kind["audio"], "PCMU/8000", "audio", 8000)
        if audio.get("opus") is not None:
            return fail("PCMU csv was parsed as having Opus TOC columns")
        opus_rtp = series(opus["charts"]["rtp-vs-capture"]["plots"][0], "RTP time")
        for index, point in enumerate(opus_rtp):
            if not close(point["y"], index * 0.02, 1e-5):
                return fail("opus rtp time %s at packet %s" % (point["y"], index))

    print("chart csv ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
