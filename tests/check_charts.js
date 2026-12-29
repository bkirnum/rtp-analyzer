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

test("mitigation chart marks recoveries and splits a loss burst", () => {
  const csv = audioCsv([
    { ts: 0, seq: 10, capture: 0, rtp: 0, dt: 0, rtpDelta: 0, tsDelta: 0, gap: 0 },
    { ts: 160, seq: 11, capture: 0.02, rtp: 0.02, dt: 0.02, rtpDelta: 0.02, tsDelta: 160, gap: 1 },
    { ts: 640, seq: 14, capture: 0.06, rtp: 0.06, dt: 0.04, rtpDelta: 0.04, tsDelta: 480, gap: 3 },
  ]);
  const stream = {
    codec: "PCMU/8000",
    media_kind: "audio",
    clock_rate: 8000,
    csv: csv,
    mitigation: {
      playout_window_s: 0.2,
      wire_lost: 2,
      residual_lost: 1,
      recovered_rtx: 1,
      recovered_red: 0,
      recovered_fec: 0,
      recovered_lbrr: 1,
      flexfec_repair_window: true,
      flexfec_repair_window_s: 1,
      late_recoveries: 1,
      nack_requests: 2,
      series: [
        { t: 0, wire: 0, residual: 0 },
        { t: 0.06, wire: 2, residual: 2 },
        { t: 0.1, wire: 2, residual: 1 },
      ],
      recoveries: [
        { t: 0.1, seq: 12, technique: "rtx", delay_s: 0.04, basis: "nack", late: false },
        { t: 0.08, seq: 12, technique: "FlexFEC", delay_s: 0.02, basis: "loss", late: false },
        { t: 0.12, seq: 13, technique: "LBRR", delay_s: 0.05, basis: "loss", late: false },
        { t: 0.4, seq: 13, technique: "rtx", delay_s: 0.34, basis: "nack", late: true },
      ],
      rtx_delays_s: [0.04, 0.34],
      gaps: [{ prev_t: 0.02, t: 0.06, lost: 2, recovered: 1, late: 1, residual: 1 }],
      notes: ["FlexFEC is detected from SDP or from flexfec packets."],
    },
  };
  const parsed = charts.parseStreamCsv(csv);
  const detected = charts.detectEvents(stream, parsed.samples);
  assert.strictEqual(detected.loss.length, 1);
  assert.deepStrictEqual(charts.lossRecoveryForEvent(detected.loss[0], stream.mitigation), {
    lost: 2, recovered: 1, residual: 1, late: 1,
  });
  assert.strictEqual(charts.lossRecoveryForEvent(detected.loss[0], null), null);
  const built = charts.chartsFor(stream).find((item) => item.id === "mitigation").build(stream, parsed.samples);
  assert.ok(built.summary.indexOf("Wire loss 2") !== -1);
  assert.ok(built.summary.indexOf("residual 1") !== -1);
  assert.ok(built.summary.indexOf("LBRR 1") !== -1);
  assert.ok(built.caption.indexOf("repair-window of 1000 ms") !== -1);
  assert.ok(built.caption.indexOf("Opus LBRR") !== -1);
  assert.ok(built.summary.indexOf("burst packets recovered 1 of 2") !== -1);
  const loss = built.modes.find((mode) => mode.id === "loss").plots[0];
  assert.strictEqual(loss.series.find((series) => series.name === "RTX").points.length, 1);
  const fecPoints = loss.series.find((series) => series.name === "FEC").points;
  assert.strictEqual(fecPoints.length, 1);
  assert.ok(fecPoints[0].note.indexOf("FlexFEC") !== -1);
  const lbrrPoints = loss.series.find((series) => series.name === "LBRR").points;
  assert.strictEqual(lbrrPoints.length, 1);
  assert.ok(lbrrPoints[0].note.indexOf("LBRR") !== -1);
  assert.strictEqual(loss.series.find((series) => series.name === "Late").points.length, 1);
  assert.ok(loss.bands.some((band) => band.kind === "loss"));
  const delay = built.modes.find((mode) => mode.id === "rtx-delay").plots[0];
  assert.strictEqual(delay.guides[0].type, "vertical");
  assert.strictEqual(delay.guides[0].x, 200);
  assert.ok(delay.series[0].points.some((point) => point.x < 200 && point.y === 1));
  assert.ok(delay.series[0].points.some((point) => point.x >= 200 && point.y === 1));
  const bare = charts.chartsFor({ media_kind: "audio" }).find((item) => item.id === "mitigation").build(
    { media_kind: "audio", codec: "PCMU/8000" },
    parsed.samples,
  );
  assert.ok(bare.summary.indexOf("No mitigation report") !== -1);
});

test("rtcp chart marks RTT and keyframe requests", () => {
  const stream = {
    media_kind: "audio",
    rtcp: {
      sender_reports: 1,
      receiver_reports: 1,
      pli: 1,
      fir: 0,
      nack: 0,
      have_rtt: true,
      rtt_last_seconds: 0.064377,
      markers: [
        { kind: "rtt", time_seconds: 0.26, rtt_seconds: 0.064377 },
        { kind: "pli", time_seconds: 0.145, detail: "picture loss indication" },
      ],
    },
  };
  const built = charts.chartsFor(stream).find((item) => item.id === "rtcp").build(stream, []);
  assert.ok(built.summary.indexOf("RTT 0.064377") !== -1);
  assert.strictEqual(built.plots[0].series[0].points.length, 1);
  assert.strictEqual(built.plots[0].series[1].points.length, 1);
  const bare = charts.chartsFor({ media_kind: "audio" }).find((item) => item.id === "rtcp").build(
    { media_kind: "audio" },
    [],
  );
  assert.ok(bare.summary.indexOf("No RTCP report") !== -1);
});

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
    ["rtp-vs-capture", "sequence-gaps", "jitter", "mitigation", "rtcp"],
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

const audioStream = { codec: "PCMU/8000", media_kind: "audio", clock_rate: 8000 };
const videoStream = { codec: "H264/90000", media_kind: "video", clock_rate: 90000 };

function audioFromSteps(steps) {
  let capture = 0;
  let rtp = 0;
  let seq = 1000;
  let ts = 80000;
  return steps.map((step, index) => {
    capture += step.dt;
    rtp += step.tsDelta / 8000;
    ts += step.tsDelta;
    seq += step.gap;
    return {
      index: index,
      captureS: capture,
      rtpS: rtp,
      seqGap: step.gap,
      interarrivalS: step.dt,
      timestamp: ts,
      timestampDelta: step.tsDelta,
      rtpDeltaS: step.tsDelta / 8000,
      marker: 0,
      sequence: seq,
      payloadSize: 160,
    };
  });
}

function audioSteps(count, at) {
  const steps = [];
  for (let i = 0; i < count; i++) {
    const spec = at(i) || {};
    const gap = spec.gap !== undefined ? spec.gap : (i === 0 ? 0 : 1);
    const packets = gap > 0 ? gap : 1;
    steps.push({
      dt: spec.dt !== undefined ? spec.dt : (i === 0 ? 0 : 0.02 * packets),
      tsDelta: spec.tsDelta !== undefined ? spec.tsDelta : (i === 0 ? 0 : 160 * packets),
      gap: gap,
    });
  }
  return audioFromSteps(steps);
}

function videoFrames(frameCount, lateIndex, extra) {
  const samples = [];
  let seq = 1;
  for (let frame = 0; frame < frameCount; frame++) {
    const shift = lateIndex !== undefined && frame >= lateIndex ? extra : 0;
    const timestamp = 900000 + frame * 3000;
    const rtpS = (frame * 3000) / 90000;
    for (let packet = 0; packet < 3; packet++) {
      const captureS = frame / 30 + shift + packet * 0.001;
      const prev = samples[samples.length - 1];
      const tsDelta = prev ? timestamp - prev.timestamp : 0;
      samples.push({
        index: samples.length,
        captureS: captureS,
        rtpS: rtpS,
        seqGap: prev ? 1 : 0,
        interarrivalS: prev ? captureS - prev.captureS : 0,
        timestamp: timestamp,
        timestampDelta: tsDelta,
        rtpDeltaS: tsDelta / 90000,
        marker: packet === 2 ? 1 : 0,
        sequence: seq,
      });
      seq += 1;
    }
  }
  return samples;
}

function chartById(stream, samples, id) {
  return charts.chartsFor(stream).find((item) => item.id === id).build(stream, samples);
}

test("flat 20 ms audio needs a stall past the published floors", () => {
  const rules = charts.eventThresholds;
  const scale = Math.max(0, 0.02 * rules.interarrivalRelativeFloor, rules.interarrivalAbsoluteFloorS);
  const iaLimit = 0.02 + rules.interarrivalK * scale;
  const exLimit = rules.excessK * rules.excessAbsoluteFloorS;
  assert.ok(0.04 < iaLimit);
  assert.ok(0.14 > iaLimit);
  assert.ok(0.02 < exLimit);
  assert.ok(0.12 > exLimit);
  assert.strictEqual(rules.minObservations, 8);
  assert.strictEqual(rules.lossMinPackets, 2);
});

test("a stall and a clean loss burst are separate events", () => {
  const samples = audioSteps(60, (i) => {
    if (i === 20) return { dt: 0.14 };
    if (i === 40) return { gap: 5 };
    return null;
  });
  const detected = charts.detectEvents(audioStream, samples);
  assert.strictEqual(detected.summary.timingLevel, "packet");
  assert.strictEqual(detected.congestion.length, 1);
  const stall = detected.congestion[0];
  assert.strictEqual(stall.startS, samples[19].captureS);
  assert.strictEqual(stall.endS, samples[20].captureS);
  assert.deepStrictEqual(stall.signals, ["interarrival"]);
  assert.ok(Math.abs(stall.peakJitterMs - 7.5) < 1e-6);
  assert.ok(Math.abs(stall.peakInterarrivalMs - 140) < 1e-6);
  assert.strictEqual(stall.lostPackets, 0);
  assert.strictEqual(detected.loss.length, 1);
  assert.strictEqual(detected.loss[0].burstLength, 4);
  assert.strictEqual(detected.loss[0].burstCount, 1);
  assert.strictEqual(detected.loss[0].startS, samples[39].captureS);
  assert.strictEqual(detected.loss[0].endS, samples[40].captureS);
  assert.strictEqual(detected.summary.congestionCount, 1);
  assert.ok(Math.abs(detected.summary.durationS - (samples[20].captureS - samples[19].captureS)) < 1e-9);
  assert.strictEqual(detected.summary.lossBurstCount, 1);
  assert.strictEqual(detected.summary.lostPackets, 4);
  assert.ok(Math.abs(detected.summary.lossPercent - (100 * 4) / 64) < 1e-9);
  assert.ok(detected.summaryText.indexOf("1 congestion event") !== -1);
  assert.ok(detected.summaryText.indexOf("1 loss burst") !== -1);
  assert.deepStrictEqual(detected.events.map((event) => event.kind), ["congestion", "loss"]);

  const jitter = chartById(audioStream, samples, "jitter");
  const sequence = chartById(audioStream, samples, "sequence-gaps");
  const clock = chartById(audioStream, samples, "rtp-vs-capture");
  jitter.modes[0].plots.forEach((plot) => {
    assert.deepStrictEqual(plot.bands.map((band) => band.kind), ["congestion", "loss"]);
    assert.strictEqual(plot.bands[0].x0, stall.startS);
    assert.strictEqual(plot.bands[0].x1, stall.endS);
    assert.strictEqual(plot.bands[0].label, "Congestion");
    assert.strictEqual(plot.bands[0].swatch, "#b45309");
    assert.strictEqual(plot.bands[1].label, "Loss burst");
    assert.strictEqual(plot.bands[1].swatch, "#b42318");
  });
  assert.deepStrictEqual(sequence.plots[0].bands.map((band) => band.kind), ["congestion", "loss"]);
  assert.deepStrictEqual(clock.plots[1].bands.map((band) => band.x0), [stall.startS, detected.loss[0].startS]);

  const csv = audioCsv(samples.map((sample) => ({
    ts: sample.timestamp,
    seq: sample.sequence,
    capture: sample.captureS,
    rtp: sample.rtpS,
    dt: sample.interarrivalS,
    rtpDelta: sample.rtpDeltaS,
    tsDelta: sample.timestampDelta,
    gap: sample.seqGap,
  })));
  const parsed = charts.parseStreamCsv(csv);
  const fromCsv = charts.detectEvents(audioStream, parsed.samples);
  assert.strictEqual(fromCsv.congestion.length, 1);
  assert.strictEqual(fromCsv.loss.length, 1);
  assert.ok(Math.abs(fromCsv.congestion[0].peakJitterMs - 7.5) < 1e-6);
  assert.strictEqual(fromCsv.loss[0].burstLength, 4);
});

test("sustained jitter flags without a single inter-arrival spike", () => {
  const samples = audioSteps(76, (i) => (i >= 50 && i < 66) ? { dt: 0.05 } : null);
  const detected = charts.detectEvents(audioStream, samples);
  assert.strictEqual(detected.congestion.length, 1);
  assert.deepStrictEqual(detected.congestion[0].signals, ["jitter"]);
  assert.strictEqual(detected.congestion[0].lostPackets, 0);
  assert.strictEqual(detected.loss.length, 0);
  assert.ok(detected.congestion[0].peakJitterMs > 16);
  assert.ok(detected.congestion[0].peakJitterMs < 30);
  assert.ok(detected.congestion[0].startS > samples[50].captureS);
  assert.ok(detected.congestion[0].endS < samples[75].captureS);
});

test("nearby stalls merge and distant stalls stay separate", () => {
  const merged = charts.detectEvents(audioStream, audioSteps(55, (i) => (i === 30 || i === 32) ? { dt: 0.12 } : null));
  assert.strictEqual(merged.congestion.length, 1);
  assert.strictEqual(merged.loss.length, 0);
  assert.deepStrictEqual(merged.congestion[0].signals, ["interarrival"]);
  const apart = charts.detectEvents(audioStream, audioSteps(80, (i) => (i === 20 || i === 60) ? { dt: 0.12 } : null));
  assert.strictEqual(apart.congestion.length, 2);
  assert.ok(apart.congestion[1].startS - apart.congestion[0].endS > 0.4);
});

test("loss clusters need two packets, and a short stream still reports a burst", () => {
  const clustered = charts.detectEvents(audioStream, audioSteps(40, (i) => (i === 10 || i === 12 || i === 30) ? { gap: 2 } : null));
  assert.strictEqual(clustered.congestion.length, 0);
  assert.strictEqual(clustered.loss.length, 1);
  assert.strictEqual(clustered.loss[0].burstLength, 2);
  assert.strictEqual(clustered.loss[0].burstCount, 2);
  const burst = charts.detectEvents(audioStream, audioSteps(6, (i) => i === 4 ? { gap: 5 } : null));
  assert.strictEqual(burst.congestion.length, 0);
  assert.strictEqual(burst.loss.length, 1);
  assert.strictEqual(burst.loss[0].burstLength, 4);
  assert.ok(burst.summaryText.indexOf("No congestion events") === 0);
  assert.ok(burst.summaryText.indexOf("1 loss burst") !== -1);
  const oneGap = charts.detectEvents(audioStream, audioSteps(20, (i) => i === 8 ? { gap: 3 } : null));
  assert.strictEqual(oneGap.congestion.length, 0);
  assert.strictEqual(oneGap.loss.length, 1);
  assert.strictEqual(oneGap.loss[0].burstLength, 2);
  assert.strictEqual(oneGap.loss[0].burstCount, 1);
  const none = charts.detectEvents(audioStream, []);
  assert.strictEqual(none.summaryText, "No congestion events or loss bursts.");
  const zoom = charts.focusWindow({ startS: 1, endS: 1.14 });
  assert.ok(Math.abs(zoom.x0 - (1 - 0.084)) < 1e-9);
  assert.ok(Math.abs(zoom.x1 - (1.14 + 0.084)) < 1e-9);
});

test("packets lost inside a congestion window are counted once", () => {
  const samples = audioSteps(30, (i) => i === 12 ? { dt: 0.16, gap: 4, tsDelta: 160 } : null);
  const detected = charts.detectEvents(audioStream, samples);
  assert.strictEqual(detected.congestion.length, 1);
  assert.ok(detected.congestion[0].signals.indexOf("interarrival") !== -1);
  assert.strictEqual(detected.congestion[0].lostPackets, 3);
  assert.strictEqual(detected.loss.length, 1);
  assert.strictEqual(detected.loss[0].burstLength, 3);
  assert.strictEqual(detected.summary.lostPackets, 3);
  assert.ok(Math.abs(detected.summary.lossPercent - (100 * 3) / 33) < 1e-9);
});

test("mild audio jitter and one lost packet are not events", () => {
  const samples = audioSteps(48, (i) => {
    if (i === 20) return { gap: 2 };
    if (i === 0) return null;
    return { dt: 0.02 + Math.sin(i) * 0.002 };
  });
  const detected = charts.detectEvents(audioStream, samples);
  assert.strictEqual(detected.congestion.length, 0);
  assert.strictEqual(detected.loss.length, 0);
  assert.strictEqual(detected.summaryText, "No congestion events or loss bursts.");
  assert.strictEqual(chartById(audioStream, samples, "jitter").modes[0].plots[0].bands.length, 0);
});

test("a clean video frame comb is not congestion, and one late frame is", () => {
  const clean = videoFrames(12);
  const observations = charts.timingObservations(videoStream, clean);
  assert.strictEqual(observations.level, "frame");
  assert.strictEqual(observations.length, 11);
  observations.forEach((obs) => {
    assert.ok(Math.abs(obs.interarrivalS - 1 / 30) < 1e-9);
  });
  const quiet = charts.detectEvents(videoStream, clean);
  assert.strictEqual(quiet.congestion.length, 0);
  assert.strictEqual(quiet.loss.length, 0);
  assert.strictEqual(quiet.summary.timingLevel, "frame");
  const jitter = chartById(videoStream, clean, "jitter");
  const packetGaps = jitter.modes[0].plots[0].series[0].points.map((point) => point.y);
  assert.ok(packetGaps.some((y) => y < 2));
  assert.ok(packetGaps.some((y) => y > 30));
  jitter.modes.forEach((mode) => {
    mode.plots.forEach((plot) => assert.strictEqual(plot.bands.length, 0));
  });
  assert.strictEqual(chartById(videoStream, clean, "sequence-gaps").plots[0].bands.length, 0);

  const late = videoFrames(12, 8, 0.2);
  const detected = charts.detectEvents(videoStream, late);
  assert.strictEqual(detected.congestion.length, 1);
  assert.strictEqual(detected.loss.length, 0);
  assert.deepStrictEqual(detected.congestion[0].signals, ["interarrival"]);
  assert.strictEqual(detected.congestion[0].startS, late[23].captureS);
  assert.strictEqual(detected.congestion[0].endS, late[26].captureS);
  assert.strictEqual(detected.congestion[0].lostPackets, 0);
  const frames = chartById(videoStream, late, "jitter").modes.find((mode) => mode.id === "frames");
  assert.strictEqual(frames.plots[0].bands.length, 1);
  assert.strictEqual(frames.plots[0].bands[0].kind, "congestion");
  assert.strictEqual(frames.plots[0].bands[0].x0, late[23].captureS);
});

test("wheel zoom follows the delta and stays within 10 percent", () => {
  assert.strictEqual(chart.normalizeWheelDelta(2, 0), 2);
  assert.strictEqual(chart.normalizeWheelDelta(1, 1), chart.WHEEL_LINE_PX);
  assert.strictEqual(chart.normalizeWheelDelta(-1, 2), -chart.WHEEL_PAGE_PX);
  const small = chart.wheelSpanFactor(4, 0);
  assert.ok(Math.abs(small - Math.exp(4 * chart.WHEEL_ZOOM_K)) < 1e-12);
  assert.ok(small > 1 && small < 1.02);
  const mag = chart.wheelZoomMagnification(4, 0);
  assert.ok(Math.abs(mag - Math.exp(-4 * chart.WHEEL_ZOOM_K)) < 1e-12);
  assert.ok(Math.abs(mag * small - 1) < 1e-12);
  assert.ok(chart.wheelSpanFactor(-20, 0) < 1);
  assert.ok(chart.wheelSpanFactor(20, 0) > 1);
  assert.strictEqual(chart.wheelSpanFactor(500, 0), 1.1);
  assert.strictEqual(chart.wheelSpanFactor(-500, 0), 0.9);
  assert.strictEqual(chart.wheelSpanFactor(1, 2), 1.1);
  assert.ok(Math.abs(chart.wheelSpanFactor(1, 1) - chart.wheelSpanFactor(chart.WHEEL_LINE_PX, 0)) < 1e-12);
  const factor = chart.wheelSpanFactor(-10, 0);
  const next = chart.zoomRange(0, 100, 25, factor);
  assert.ok(Math.abs((next[1] - next[0]) - 100 * factor) < 1e-9);
  assert.ok(Math.abs((25 - next[0]) / (next[1] - next[0]) - 0.25) < 1e-9);
  assert.deepStrictEqual(chart.panRange(0, 10, 0.1), [1, 11]);
  assert.strictEqual(chart.panFraction(10, 0, 200), 0.05);
  assert.strictEqual(chart.panFraction(1000, 0, 100), 0.1);
  assert.strictEqual(chart.touchPinchFactor(100, 200), 0.9);
  assert.ok(Math.abs(chart.touchPinchFactor(100, 104) - 100 / 104) < 1e-12);
  assert.strictEqual(chart.gestureSpanFactor(1, 2), 0.9);
  assert.ok(Math.abs(chart.gestureSpanFactor(1, 1.05) - 1 / 1.05) < 1e-12);
});

test("plain wheel scrolls until the chart is active, including after a pause", () => {
  let state = chart.createGestureState();
  state = chart.reduceGesture(state, { kind: "wheel", deltaY: 12, deltaMode: 0 }).state;
  state = chart.reduceGesture(state, { kind: "wheel", deltaY: 8, deltaMode: 0 }).state;
  const paused = chart.reduceGesture(state, { kind: "wheel", deltaY: 4, deltaMode: 0 });
  assert.strictEqual(paused.effect.action, "scroll");
  assert.strictEqual(paused.effect.preventDefault, false);
  assert.strictEqual(paused.effect.zoom, false);
  assert.strictEqual(paused.state.active, false);

  const pinch = chart.reduceGesture(state, { kind: "wheel", deltaY: -40, deltaMode: 0, ctrlKey: true });
  assert.strictEqual(pinch.effect.action, "ignore");
  assert.strictEqual(pinch.effect.zoom, false);
  assert.strictEqual(pinch.effect.preventDefault, true);
  assert.strictEqual(pinch.state.active, false);

  const safari = chart.reduceGesture(state, { kind: "safari-gesture", type: "gesturechange", scale: 1.4 });
  assert.strictEqual(safari.effect.zoom, false);
  assert.strictEqual(safari.effect.preventDefault, true);
  assert.strictEqual(safari.state.active, false);

  const fingers = chart.reduceGesture(state, { kind: "touch", phase: "move", touchCount: 2 });
  assert.strictEqual(fingers.effect.action, "scroll");
  assert.strictEqual(fingers.effect.preventDefault, false);

  const sideways = chart.reduceGesture(state, { kind: "wheel", deltaX: 30, deltaY: 2, deltaMode: 0 });
  assert.strictEqual(sideways.effect.action, "scroll");
  assert.strictEqual(sideways.effect.preventDefault, false);
  assert.strictEqual(sideways.effect.pan, false);
});

test("active chart routes wheel, pinch, and pan, and Esc releases it", () => {
  let state = chart.reduceGesture(chart.createGestureState(), { kind: "activate" }).state;
  assert.strictEqual(state.active, true);

  const zoom = chart.reduceGesture(state, { kind: "wheel", deltaY: -25, deltaMode: 0 });
  assert.strictEqual(zoom.effect.action, "zoom");
  assert.strictEqual(zoom.effect.preventDefault, true);
  assert.strictEqual(zoom.effect.factor, chart.wheelSpanFactor(-25, 0));
  assert.ok(zoom.effect.factor < 1);
  assert.strictEqual(zoom.state.active, true);

  const pinch = chart.reduceGesture(state, { kind: "wheel", deltaY: 80, deltaMode: 0, ctrlKey: true });
  assert.strictEqual(pinch.effect.action, "zoom");
  assert.strictEqual(pinch.effect.factor, chart.wheelSpanFactor(80, 0));
  assert.ok(pinch.effect.factor > 1);
  const pinchSideways = chart.reduceGesture(state, { kind: "wheel", deltaX: 40, deltaY: -10, deltaMode: 0, ctrlKey: true });
  assert.strictEqual(pinchSideways.effect.action, "zoom");
  assert.strictEqual(pinchSideways.effect.pan, false);

  const sideways = chart.reduceGesture(state, { kind: "wheel", deltaX: 40, deltaY: 4, deltaMode: 0 });
  assert.strictEqual(sideways.effect.action, "pan");
  assert.strictEqual(sideways.effect.zoom, false);
  assert.strictEqual(sideways.effect.panPixelsX, 40);
  assert.strictEqual(sideways.effect.panPixelsY, 0);

  const shifted = chart.reduceGesture(state, { kind: "wheel", deltaX: 0, deltaY: 1, deltaMode: 1, shiftKey: true });
  assert.strictEqual(shifted.effect.action, "pan");
  assert.strictEqual(shifted.effect.panPixelsY, chart.WHEEL_LINE_PX);

  let gesture = chart.reduceGesture(state, { kind: "safari-gesture", type: "gesturestart", scale: 1 });
  assert.strictEqual(gesture.effect.zoom, false);
  assert.strictEqual(gesture.state.safariGesture, true);
  const duplicate = chart.reduceGesture(gesture.state, { kind: "wheel", deltaY: -50, deltaMode: 0, ctrlKey: true });
  assert.strictEqual(duplicate.effect.zoom, false);
  assert.strictEqual(duplicate.effect.preventDefault, true);
  const changed = chart.reduceGesture(gesture.state, { kind: "safari-gesture", type: "gesturechange", scale: 1.05 });
  assert.strictEqual(changed.effect.action, "zoom");
  assert.ok(Math.abs(changed.effect.factor - (1 / 1.05)) < 1e-12);
  const jumped = chart.reduceGesture(gesture.state, { kind: "safari-gesture", type: "gesturechange", scale: 2 });
  assert.strictEqual(jumped.effect.factor, 0.9);
  const ended = chart.reduceGesture(changed.state, { kind: "safari-gesture", type: "gestureend", scale: 1.05 });
  assert.strictEqual(ended.state.safariGesture, false);
  assert.strictEqual(ended.effect.zoom, false);

  const touch = chart.reduceGesture(state, { kind: "touch", phase: "move", touchCount: 2 });
  assert.strictEqual(touch.effect.action, "pinch");
  assert.strictEqual(touch.effect.preventDefault, true);
  const oneFinger = chart.reduceGesture(state, { kind: "touch", phase: "move", touchCount: 1 });
  assert.strictEqual(oneFinger.effect.preventDefault, false);
  assert.strictEqual(oneFinger.effect.zoom, false);

  ["escape", "outside", "obscured"].forEach((kind) => {
    const released = chart.reduceGesture(state, { kind: kind });
    assert.strictEqual(released.state.active, false);
    assert.strictEqual(released.effect.action, "release");
    assert.strictEqual(released.effect.reason, kind);
    const after = chart.reduceGesture(released.state, { kind: "wheel", deltaY: -30, deltaMode: 0 });
    assert.strictEqual(after.effect.action, "scroll");
    assert.strictEqual(after.effect.preventDefault, false);
  });
});

test("drag-select zooms to the time range and a plain click does not", () => {
  assert.deepStrictEqual(chart.selectionRange(0, 250, 0, 10, 0, 500), { x0: 0, x1: 5 });
  assert.deepStrictEqual(chart.selectionRange(250, 0, 0, 10, 0, 500), { x0: 0, x1: 5 });
  assert.strictEqual(chart.selectionRange(10, 12, 0, 10, 0, 500), null);

  let state = chart.createGestureState();
  state = chart.reduceGesture(state, { kind: "pointerdown", x: 20, y: 20, button: 0, pointerType: "mouse" }).state;
  state = chart.reduceGesture(state, { kind: "pointermove", x: 22, y: 21 }).state;
  const click = chart.reduceGesture(state, { kind: "pointerup", x: 22, y: 21 });
  assert.strictEqual(click.effect.action, "activate");
  assert.strictEqual(click.effect.zoom, false);
  assert.strictEqual(click.state.active, true);

  state = chart.createGestureState();
  state = chart.reduceGesture(state, { kind: "pointerdown", x: 30, y: 30, button: 0, pointerType: "mouse" }).state;
  const vertical = chart.reduceGesture(state, { kind: "pointermove", x: 31, y: 30 + chart.DRAG_SELECT_MIN_PX + 8 });
  assert.notStrictEqual(vertical.effect.action, "select-move");
  const verticalUp = chart.reduceGesture(vertical.state, { kind: "pointerup", x: 31, y: 30 + chart.DRAG_SELECT_MIN_PX + 8 });
  assert.strictEqual(verticalUp.effect.action, "none");
  assert.strictEqual(verticalUp.state.active, false);

  state = chart.createGestureState();
  state = chart.reduceGesture(state, { kind: "pointerdown", x: 100, y: 40, button: 0, pointerType: "mouse" }).state;
  const early = chart.reduceGesture(state, { kind: "pointermove", x: 100 + chart.DRAG_SELECT_MIN_PX - 0.5, y: 41 });
  assert.notStrictEqual(early.effect.action, "select-move");
  assert.strictEqual(early.state.active, false);
  const drag = chart.reduceGesture(state, { kind: "pointermove", x: 100 + chart.DRAG_SELECT_MIN_PX, y: 42 });
  assert.strictEqual(drag.effect.action, "select-move");
  assert.strictEqual(drag.effect.x0, 100);
  assert.strictEqual(drag.effect.x1, 100 + chart.DRAG_SELECT_MIN_PX);
  assert.strictEqual(drag.state.active, true);
  const commit = chart.reduceGesture(drag.state, { kind: "pointerup", x: 180, y: 44 });
  assert.strictEqual(commit.effect.action, "select-commit");
  assert.strictEqual(commit.effect.zoom, true);
  assert.strictEqual(commit.effect.x0px, 100);
  assert.strictEqual(commit.effect.x1px, 180);
  assert.strictEqual(commit.state.active, true);
  assert.deepStrictEqual(
    chart.selectionRange(commit.effect.x0px, commit.effect.x1px, 0, 8, 0, 400),
    { x0: 2, x1: 3.6 },
  );

  const right = chart.reduceGesture(chart.createGestureState(), { kind: "pointerdown", x: 5, y: 5, button: 2, pointerType: "mouse" });
  assert.strictEqual(right.state.pointer, null);

  state = chart.createGestureState();
  state = chart.reduceGesture(state, { kind: "pointerdown", x: 10, y: 10, button: 0, pointerType: "touch" }).state;
  const scroll = chart.reduceGesture(state, { kind: "pointermove", x: 12, y: 10 + chart.DRAG_SELECT_MIN_PX + 6 });
  assert.strictEqual(scroll.effect.action, "none");
  assert.strictEqual(scroll.state.pointer.cancelled, true);
  const scrollUp = chart.reduceGesture(scroll.state, { kind: "pointerup", x: 12, y: 40 });
  assert.strictEqual(scrollUp.state.active, false);
  assert.strictEqual(scrollUp.effect.action, "none");
});

if (failed) {
  console.error(failed + " chart test(s) failed");
  process.exit(1);
}
console.log("chart unit tests passed");
