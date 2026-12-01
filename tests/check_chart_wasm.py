#!/usr/bin/env python3
"""Browser JSON for a synthetic capture matches the chart series."""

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


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check_chart_wasm.py <rtp_detect.js>", file=sys.stderr)
        return 2
    wasm_js = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        capture = root / "charts.pcap"
        capture.write_bytes(fixture.pcap_bytes(fixture.streams()))
        selection = root / "selection.json"
        selection.write_text(json.dumps(fixture.selection()))
        result = subprocess.run(
            ["node", str(ROOT / "tests" / "wasm_process.js"), wasm_js, str(capture), str(selection)],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            return fail(result.stderr or result.stdout)
        document = json.loads(result.stdout)
        if document.get("error"):
            return fail(document["error"])
        streams = {item["key"]: item for item in document["streams"]}
        cases = [
            (fixture.AUDIO_KEY, "PCMU/8000", "audio", 8000, fixture.audio_packets(), 1 / 8000),
            (fixture.OPUS_KEY, "opus/48000/2", "audio", 48000, fixture.opus_packets(), 1 / 48000),
            (fixture.VIDEO_KEY, "H264/90000", "video", 90000, fixture.video_packets(), 1 / 90000),
        ]
        for key, codec, media, clock, packets, seconds_per in cases:
            stream = streams.get(key)
            if stream is None:
                return fail("missing stream " + key + " in " + " ".join(streams))
            if not stream.get("csv"):
                return fail(key + " has no csv: " + str(stream.get("decode_message")))
            csv_path = root / (media + ".csv")
            csv_path.write_text(stream["csv"])
            model = subprocess.run(
                ["node", str(ROOT / "tests" / "check_charts.js"), "--model", str(csv_path),
                 "--codec", codec, "--media", media, "--clock-rate", str(clock)],
                check=False, capture_output=True, text=True,
            )
            if model.returncode != 0:
                return fail(model.stderr or model.stdout)
            built = json.loads(model.stdout)
            counts = fixture.sequence_counts(fixture.expected_rows(packets, seconds_per))
            got = built["charts"]["sequence-gaps"]["counts"]
            if got["lost"] != stream["lost_packets"] or got["lost"] != counts["lost"]:
                return fail("%s lost chart %s json %s expected %s" % (key, got["lost"], stream["lost_packets"], counts["lost"]))
            if got["duplicates"] != stream["duplicates"] or got["outOfOrder"] != stream["out_of_order"]:
                return fail("%s sequence json %s chart %s" % (key, stream["duplicates"], got))
            if got["duplicates"] != counts["duplicates"] or got["outOfOrder"] != counts["outOfOrder"]:
                return fail("%s sequence expected %s chart %s" % (key, counts, got))
            rfc = None
            for mode in built["charts"]["jitter"]["modes"]:
                if mode["id"] != "packets":
                    continue
                for plot in mode["plots"]:
                    for item in plot["series"]:
                        if item["name"] == "RFC 3550 jitter" and item["points"]:
                            rfc = item["points"][-1]["units"]
            if rfc is None:
                return fail(key + " has no RFC 3550 series")
            reported = float(stream["rfc3550_jitter_rtp_clock"])
            # The CSV stores deltas at 6 decimal places, so the recomputed
            # running estimate can differ from the engine's full-precision value
            # in the last digit or two. A tenth of a timestamp unit is still the
            # same trace on the chart.
            if abs(rfc - reported) > max(0.1, abs(reported) * 0.001):
                return fail("%s rfc3550 chart %s json %s" % (key, rfc, reported))
            if key == fixture.OPUS_KEY:
                rtp = None
                for item in built["charts"]["rtp-vs-capture"]["plots"][0]["series"]:
                    if item["name"] == "RTP time":
                        rtp = item["points"]
                for index, point in enumerate(rtp or []):
                    if abs(point["y"] - index * 0.02) > 1e-5:
                        return fail("wasm opus rtp time %s at packet %s" % (point["y"], index))
        opus = streams[fixture.OPUS_KEY]
        if int(opus.get("clock_rate") or 0) != 48000:
            return fail("opus clock_rate " + str(opus.get("clock_rate")) + ", expected 48000")
        if opus.get("encoding_parameters") != "2":
            return fail("opus encoding_parameters " + str(opus.get("encoding_parameters")) + ", expected 2")
    print("chart wasm ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
