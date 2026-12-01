// Unit tests for the chart registry. Synthetic rows only.
//   node tests/check_charts.js
//   node tests/check_charts.js --model file.csv --codec PCMU/8000 --media audio --clock-rate 8000

const assert = require("assert");
const fs = require("fs");
const charts = require("../web/charts.js");
const chart = require("../web/chart.js");

function modelFromCsv(csvPath, codec, media, clockRate) {
  const csv = fs.readFileSync(csvPath, "utf8");
  const stream = { codec: codec, media_kind: media, clock_rate: Number(clockRate) || 0, csv: csv };
  const parsed = charts.parseStreamCsv(csv);
  if (parsed.error) return { error: parsed.error };
  const first = parsed.samples[0] || {};
  const out = {
    clockHz: 1 / charts.secondsPerTimestamp(stream, parsed.samples),
    sampleCount: parsed.samples.length,
    opus: Object.prototype.hasOwnProperty.call(first, "opusMode") ? {
      mode: first.opusMode,
      bandwidth: first.opusBandwidth,
      sampleRateHz: first.opusSampleRateHz,
      frameDurationMs: first.opusFrameDurationMs,
      channels: first.opusChannels,
    } : null,
    charts: {},
  };
  charts.chartsFor(stream).forEach((definition) => {
    out.charts[definition.id] = definition.build(stream, parsed.samples);
  });
  return out;
}

const modelFlag = process.argv.indexOf("--model");
if (modelFlag !== -1) {
  const csvPath = process.argv[modelFlag + 1];
  const codec = arg("--codec");
  const media = arg("--media");
  const clockRate = arg("--clock-rate");
  process.stdout.write(JSON.stringify(modelFromCsv(csvPath, codec, media, clockRate)));
  process.exit(0);
}

function arg(flag) {
  const index = process.argv.indexOf(flag);
  return index === -1 ? "" : process.argv[index + 1];
}

let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log("ok " + name);
  } catch (error) {
    failed += 1;
    console.error("FAIL " + name);
    console.error(error);
  }
}

function csvRow(fields) {
  return fields.join(",");
}

function audioCsv(rows) {
  const header = [
    "No.", "PCAP No.", "Capture Time", "Timestamp", "Sequence Number", "SSRC", "Payload Type", "Marker",
    "Network Time (s)", "RTP Time (s)", "Network Time Normalized (s)", "RTP Time Normalized (s)",
    "Network Time Delta (s)", "  Network Time Delta Normalized Sum (s)", "RTP Time Delta (s)",
    "Network Delay (s)", "Network Jitter (s)", "Network Drift (s)", "Payload Size", "Timestamp Delta",
    "Sequence Gap", "Padding Flag", "Average Bitrate (kbps)",
  ];
  const lines = [header.join(",")];
  rows.forEach((row, index) => {
    lines.push(csvRow([
      index + 1, index + 1, "1700000000", row.ts, row.seq, "0x01020304", 0, row.marker || 0,
      row.capture, row.rtp, row.capture, row.rtp,
      row.dt, 0, row.rtpDelta, 0, 0, row.capture - row.rtp, 160, row.tsDelta, row.gap, 0, 64,
    ]));
  });
  return lines.join("\n") + "\n";
}

test("zoom, ticks, and nearest point", () => {
  assert.deepStrictEqual(chart.zoomRange(0, 10, 5, 0.5), [2.5, 7.5]);
  assert.strictEqual(chart.niceStep(10, 5), 2);
  assert.strictEqual(chart.nearestIndex([{ x: 0 }, { x: 2 }, { x: 5 }], 1.8), 1);
  const padded = chart.padDomain(1, 1);
  assert.ok(padded[0] < 1 && padded[1] > 1);
});

test("opus uses the rtpmap clock, and 48 kHz when SDP did not name one", () => {
  const playback = [{ timestampDelta: 960, rtpDeltaS: 960 / 16000 }];
  assert.strictEqual(
    charts.secondsPerTimestamp({ codec: "opus/48000/2", clock_rate: 48000, media_kind: "audio" }, playback),
    1 / 48000,
  );
  assert.strictEqual(
    charts.secondsPerTimestamp({ codec: "opus/48000/2", clock_rate: 0, media_kind: "audio" }, playback),
    1 / 48000,
  );
  assert.strictEqual(
    charts.secondsPerTimestamp({ codec: "opus", media_kind: "audio" }, playback),
    1 / 48000,
  );
});

test("registry filters by media and replaces by id", () => {
  const id = "test-bitrate";
  charts.registerChart({
    id: id,
    title: "Bitrate",
    appliesTo: (stream) => stream.media_kind === "video",
    build: () => ({ summary: "custom", plots: [] }),
  });
  assert.ok(charts.chartsFor({ media_kind: "video" }).some((item) => item.id === id));
  assert.ok(!charts.chartsFor({ media_kind: "audio" }).some((item) => item.id === id));
  charts.registerChart({
    id: id,
    title: "Bitrate again",
    appliesTo: () => false,
    build: () => ({ summary: "replaced", plots: [] }),
  });
  assert.strictEqual(charts.chartsFor({ media_kind: "video" }).filter((item) => item.id === id).length, 0);
  charts.unregisterChart(id);
  assert.deepStrictEqual(
    charts.chartsFor({ media_kind: "audio" }).map((item) => item.id),
    ["rtp-vs-capture", "sequence-gaps", "jitter"],
  );
});

test("clock, sequence, and jitter charts from a crafted CSV", () => {
  const csv = audioCsv([
    { ts: 100000, seq: 10, capture: 0, rtp: 0, dt: 0, rtpDelta: 0, tsDelta: 0, gap: 0 },
    { ts: 100160, seq: 11, capture: 0.02, rtp: 0.02, dt: 0.02, rtpDelta: 0.02, tsDelta: 160, gap: 1 },
    { ts: 100320, seq: 13, capture: 0.05, rtp: 0.04, dt: 0.03, rtpDelta: 0.02, tsDelta: 160, gap: 2 },
    { ts: 100320, seq: 13, capture: 0.06, rtp: 0.04, dt: 0.01, rtpDelta: 0, tsDelta: 0, gap: 0 },
    { ts: 100160, seq: 12, capture: 0.07, rtp: 0.02, dt: 0.01, rtpDelta: -0.02, tsDelta: -160, gap: -1 },
  ]);
  const stream = { codec: "PCMU/8000", media_kind: "audio", clock_rate: 8000 };
  const parsed = charts.parseStreamCsv(csv);
  assert.strictEqual(parsed.error, "");
  assert.strictEqual(parsed.samples.length, 5);
  const built = {};
  charts.chartsFor(stream).forEach((definition) => {
    built[definition.id] = definition.build(stream, parsed.samples);
  });

  const clock = built["rtp-vs-capture"];
  assert.strictEqual(clock.plots[0].guides[0].type, "identity");
  assert.ok(Math.abs(clock.plots[0].series[0].points[2].y - 0.04) < 1e-9);
  assert.ok(Math.abs(clock.plots[1].series[0].points[2].y - 10) < 1e-9);
  assert.ok(clock.summary.indexOf("8000 Hz") !== -1);

  const gaps = built["sequence-gaps"];
  assert.deepStrictEqual(gaps.counts, { lost: 1, outOfOrder: 1, duplicates: 1, inOrder: 1 });
  const lost = gaps.plots[0].series.find((series) => series.name === "Lost");
  const duplicate = gaps.plots[0].series.find((series) => series.name === "Duplicate");
  const reorder = gaps.plots[0].series.find((series) => series.name === "Out of order");
  assert.strictEqual(lost.points[0].y, 1);
  assert.strictEqual(duplicate.points[0].y, -1);
  assert.strictEqual(reorder.points[0].y, -2);

  const jitter = built.jitter;
  assert.strictEqual(jitter.modes.length, 1);
  assert.strictEqual(jitter.modes[0].id, "packets");
  const arrival = jitter.modes[0].plots[0].series[0].points;
  assert.deepStrictEqual(arrival.map((point) => point.y), [20, 30, 10, 10]);
  assert.strictEqual(jitter.modes[0].plots[1].series[0].name, "RFC 3550 jitter");
  const rfc = charts.rfc3550(parsed.samples, 1 / 8000);
  assert.strictEqual(rfc[0].units, 0);
  assert.strictEqual(rfc[1].units, 5);
  assert.ok(Math.abs(rfc[1].y - 0.625) < 1e-9);
});

test("video frames split on timestamp and marker", () => {
  const samples = [
    { index: 0, captureS: 0, rtpS: 0, timestamp: 900000, marker: 0, timestampDelta: 0, rtpDeltaS: 0, interarrivalS: 0, seqGap: 0, sequence: 1 },
    { index: 1, captureS: 0.001, rtpS: 0, timestamp: 900000, marker: 1, timestampDelta: 0, rtpDeltaS: 0, interarrivalS: 0.001, seqGap: 1, sequence: 2 },
    { index: 2, captureS: 0.034, rtpS: 3000 / 90000, timestamp: 903000, marker: 1, timestampDelta: 3000, rtpDeltaS: 3000 / 90000, interarrivalS: 0.033, seqGap: 1, sequence: 3 },
  ];
  const frames = charts.groupFrames(samples);
  assert.strictEqual(frames.length, 2);
  assert.strictEqual(frames[0].packets, 2);
  const points = charts.framePoints(frames, "last");
  assert.ok(Math.abs(points.arrival[0].y - 33) < 1e-9);
  assert.ok(Math.abs(points.expected[0].y - 1000 / 30) < 1e-9);
  const stream = { codec: "H264/90000", media_kind: "video", clock_rate: 90000 };
  const jitter = charts.chartsFor(stream).find((item) => item.id === "jitter").build(stream, samples);
  assert.deepStrictEqual(jitter.modes.map((mode) => mode.id), ["packets", "frames"]);
});

test("quoted commas in later columns do not move the gap", () => {
  const header = "Network Time Normalized (s), RTP Time Normalized (s), Sequence Gap, Network Time Delta (s), Timestamp, Timestamp Delta, RTP Time Delta (s), Marker, Sequence Number, Packet Info";
  const row = '0,0,0,0,10,0,0,0,7,"loss, then text"';
  const next = "0.02,0.02,1,0.02,170,160,0.02,1,8,ok";
  const parsed = charts.parseStreamCsv([header, row, next].join("\n"));
  assert.strictEqual(parsed.error, "");
  assert.strictEqual(parsed.samples[1].seqGap, 1);
  assert.strictEqual(parsed.samples[1].sequence, 8);
  assert.strictEqual(parsed.samples[0].sequence, 7);
});

test("Opus TOC columns do not shift the chart fields", () => {
  const header = [
    "No.", "PCAP No.", "Capture Time", "Timestamp", "Sequence Number", "SSRC", "Payload Type", "Marker",
    "Network Time (s)", "RTP Time (s)", "Network Time Normalized (s)", "RTP Time Normalized (s)",
    "Network Time Delta (s)", "  Network Time Delta Normalized Sum (s)", "RTP Time Delta (s)",
    "Network Delay (s)", "Network Jitter (s)", "Network Drift (s)", "Payload Size", "Timestamp Delta",
    "Sequence Gap", "Padding Flag", "Average Bitrate (kbps)",
    "Opus Coding Mode", "Opus Bandwidth", "Opus Sample Rate (Hz)", "Opus Frame Duration (ms)", "Opus Channels",
    "RFC2833 Event", "RFC2833 End of Event", "RFC2833 Duration", "RFC2833 Event Volume", "Comfort Noise Level", "Abs Mean",
  ].join(",");
  const row = [
    "1, 1, 1700000000, 48000, 1000, 0x11111111, 96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 16",
    "SILK", "WB", "16000", "20", "2",
    "", "0", "0", "0", "0", "0",
  ].join(",");
  const next = [
    "2, 2, 1700000000.02, 48960, 1001, 0x11111111, 96, 0, 0.02, 0.02, 0.02, 0.02, 0.02, 0, 0.02, 0, 0, 0, 20, 960, 1, 0, 32",
    "CELT", "FB", "48000", "2.5", "1",
    "", "0", "0", "0", "0", "0",
  ].join(",");
  const empty = [
    "3, 3, 1700000000.04, 49920, 1003, 0x11111111, 96, 0, 0.04, 0.04, 0.04, 0.04, 0.02, 0, 0.02, 0, 0, 0, 4, 960, 2, 0, 16",
    "", "", "", "", "",
    "", "0", "0", "0", "0", "0",
  ].join(",");
  const parsed = charts.parseStreamCsv([header, row, next, empty].join("\n"));
  assert.strictEqual(parsed.error, "");
  assert.strictEqual(parsed.samples.length, 3);
  assert.strictEqual(parsed.samples[1].seqGap, 1);
  assert.strictEqual(parsed.samples[1].sequence, 1001);
  assert.strictEqual(parsed.samples[1].timestampDelta, 960);
  assert.ok(Math.abs(parsed.samples[1].captureS - 0.02) < 1e-9);
  assert.strictEqual(parsed.samples[1].opusMode, "CELT");
  assert.strictEqual(parsed.samples[1].opusBandwidth, "FB");
  assert.strictEqual(parsed.samples[1].opusSampleRateHz, 48000);
  assert.strictEqual(parsed.samples[1].opusFrameDurationMs, 2.5);
  assert.strictEqual(parsed.samples[1].opusChannels, 1);
  assert.strictEqual(parsed.samples[2].seqGap, 2);
  assert.ok(Number.isNaN(parsed.samples[2].opusMode));
  const stream = { codec: "opus/48000/2", media_kind: "audio", clock_rate: 48000 };
  const gaps = charts.chartsFor(stream).find((item) => item.id === "sequence-gaps").build(stream, parsed.samples);
  assert.strictEqual(gaps.counts.lost, 1);
  assert.strictEqual(1 / charts.secondsPerTimestamp(stream, parsed.samples), 48000);
});

test("a CSV without the chart columns is rejected", () => {
  const parsed = charts.parseStreamCsv("No., Sequence Number\n1, 2\n");
  assert.ok(parsed.error.indexOf("missing columns") !== -1);
});

if (failed) {
  console.error(failed + " chart test(s) failed");
  process.exit(1);
}
console.log("chart unit tests passed");
