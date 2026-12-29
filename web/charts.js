// Chart registry for one processed stream.
//
// The per-packet record is the CSV the engine already writes. Columns are
// read by header name, so audio rows, video rows, and the extra video
// columns the native tool appends all feed the same samples. RTP time is
// "RTP Time Normalized (s)": the unwrapped timestamp minus the first
// timestamp, divided by the RTP clock. Opus uses 48 kHz there even when the
// decoded audio rate or the channel count is different. Capture time is
// "Network Time Normalized (s)". Sequence Gap is the engine's 16-bit
// difference from the previous sequence number.
//
// Add a chart from the page after this file loads:
//
//   RtpCharts.registerChart({
//     id: "bitrate",
//     title: "Bitrate",
//     appliesTo: function (stream) { return stream.media_kind === "video"; },
//     build: function (stream, samples) {
//       return {
//         summary: samples.length + " packets",
//         caption: "Average bitrate column from the CSV.",
//         plots: [{
//           xLabel: "Capture time (s)",
//           yLabel: "kbps",
//           series: [{
//             name: "Bitrate",
//             color: "#1f4b99",
//             kind: "line",
//             points: samples.map(function (sample) {
//               return { x: sample.captureS, y: sample.bitrateKbps };
//             }),
//           }],
//         }],
//       };
//     },
//   });
//
// appliesTo decides which streams get a tab. build returns the model the
// canvas draws. samples[] fields: index, captureS, rtpS, seqGap,
// interarrivalS, timestamp, timestampDelta, rtpDeltaS, marker, sequence,
// payloadSize, bitrateKbps, and, on a clear Opus CSV, opusMode,
// opusBandwidth, opusSampleRateHz, opusFrameDurationMs, opusChannels.
// A plot series kind is "line", "markers", or "stems". A plot may set bands
// to [{ x0, x1, color, swatch, label, kind }] to shade a time window. color
// is the fill and swatch is the legend chip. Set model.modes
// to [{ id, label, plots }] when one chart has more than one view (the jitter
// chart does this for video frames). model.focus { x0, x1 } opens zoomed to
// that span. Registering an id that already exists replaces that chart.
//
// detectEvents(stream, samples) finds congestion and loss bursts from these
// columns. Video congestion uses one observation per frame, on the same
// grouping as the Frames view, so the intra-frame arrival comb is not a
// spike. The built-in charts shade those windows. mount() lists them above
// the tabs; choosing one sets model.focus. When stream.mitigation is present,
// a loss-burst row also says how many of its packets were recovered. Add a
// kind in EVENT_STYLES when a later pass detects something else. The charts
// only shade and list events. The Mitigation chart reads stream.mitigation
// rather than a new per-packet column.
//
// To use another CSV column, add it to COLUMN_FIELDS. The header text has
// to match the engine, including the double space before
// "Network Time Delta Normalized Sum (s)". Extra columns are ignored until
// they are listed. That includes the five Opus TOC columns the engine
// inserts before "RFC2833 Event". Numeric cells stay numbers. A cell that
// is not a number, such as Opus Coding Mode, stays text.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.RtpCharts = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  const COLUMN_FIELDS = {
    "Network Time Normalized (s)": "captureS",
    "RTP Time Normalized (s)": "rtpS",
    "Sequence Gap": "seqGap",
    "Network Time Delta (s)": "interarrivalS",
    "Timestamp": "timestamp",
    "Timestamp Delta": "timestampDelta",
    "RTP Time Delta (s)": "rtpDeltaS",
    "Marker": "marker",
    "Sequence Number": "sequence",
    "Payload Size": "payloadSize",
    "Average Bitrate (kbps)": "bitrateKbps",
    // Cleartext Opus only. Inserted before the RFC2833 columns.
    "Opus Coding Mode": "opusMode",
    "Opus Bandwidth": "opusBandwidth",
    "Opus Sample Rate (Hz)": "opusSampleRateHz",
    "Opus Frame Duration (ms)": "opusFrameDurationMs",
    "Opus Channels": "opusChannels",
  };

  const REQUIRED = ["captureS", "rtpS", "seqGap", "interarrivalS", "timestamp", "timestampDelta", "rtpDeltaS", "marker", "sequence"];

  const COLOR = {
    rtp: "#1f4b99",
    diff: "#9a3412",
    loss: "#b42318",
    reorder: "#b45309",
    duplicate: "#6d28d9",
    inOrder: "#98a2b3",
    arrival: "#0f6e56",
    expected: "#1f4b99",
    rfc: "#9a3412",
    congestionBand: "rgba(180, 83, 9, 0.20)",
    lossBand: "rgba(180, 35, 24, 0.18)",
    wire: "#b42318",
    residual: "#0f6e56",
    rtx: "#1f4b99",
    red: "#7c3aed",
    fec: "#0e7490",
    lbrr: "#be185d",
    late: "#667085",
  };

  // median + k * scale, with scale = max(MAD, fraction of the median, floor).
  // MAD is the raw median absolute deviation. The floors keep a flat stream
  // from flagging a one-sample wobble, and the inter-arrival rule also
  // requires the extra delay (capture gap minus RTP gap) so a clean sequence
  // gap is loss rather than congestion. Video does not use packet gaps: a
  // frame's packets arrive together, and the next frame waits a frame period.
  const EVENT_THRESHOLDS = {
    minObservations: 8,
    interarrivalK: 6,
    interarrivalRelativeFloor: 0.35,
    interarrivalAbsoluteFloorS: 0.005,
    excessK: 6,
    excessRelativeFloor: 0.5,
    excessAbsoluteFloorS: 0.008,
    jitterK: 8,
    jitterRelativeFloor: 0.5,
    jitterAbsoluteFloorMs: 2,
    mergeIntervals: 3,
    mergeFloorS: 0.1,
    lossMergeIntervals: 4,
    lossMergeFloorS: 0.1,
    lossMinPackets: 2,
  };

  const EVENT_STYLES = {
    congestion: { color: COLOR.congestionBand, swatch: "#b45309", label: "Congestion" },
    loss: { color: COLOR.lossBand, swatch: "#b42318", label: "Loss burst" },
  };

  const registry = [];

  function registerChart(definition) {
    if (!definition || !definition.id || typeof definition.build !== "function") {
      throw new Error("a chart needs an id and a build function");
    }
    const index = registry.findIndex((item) => item.id === definition.id);
    if (index >= 0) registry[index] = definition;
    else registry.push(definition);
    return definition.id;
  }

  function unregisterChart(id) {
    const index = registry.findIndex((item) => item.id === id);
    if (index >= 0) registry.splice(index, 1);
  }

  function chartsFor(stream) {
    return registry.filter((definition) => {
      if (typeof definition.appliesTo !== "function") return true;
      return !!definition.appliesTo(stream || {});
    });
  }

  function splitCsv(line) {
    const fields = [];
    let current = "";
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quoted) {
        if (ch === '"') {
          if (line[i + 1] === '"') {
            current += '"';
            i++;
          } else quoted = false;
        } else current += ch;
      } else if (ch === '"') quoted = true;
      else if (ch === ",") {
        fields.push(current.trim());
        current = "";
      } else current += ch;
    }
    fields.push(current.trim());
    return fields;
  }

  function cellValue(raw) {
    if (raw === undefined || raw === "") return NaN;
    const value = Number(raw);
    return Number.isFinite(value) ? value : raw;
  }

  function parseStreamCsv(csv) {
    const text = String(csv || "").replace(/^\uFEFF/, "");
    const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
    if (lines.length < 2) return { samples: [], error: "This stream has no per-packet CSV to chart." };
    const header = splitCsv(lines[0]);
    const indexByField = {};
    header.forEach((name, index) => {
      const field = COLUMN_FIELDS[name];
      if (field) indexByField[field] = index;
    });
    const missing = REQUIRED.filter((field) => indexByField[field] === undefined);
    if (missing.length) {
      return { samples: [], error: "CSV is missing columns the charts need: " + missing.join(", ") + "." };
    }
    const samples = [];
    for (let rowIndex = 1; rowIndex < lines.length; rowIndex++) {
      const cells = splitCsv(lines[rowIndex]);
      const sample = { index: samples.length };
      Object.keys(indexByField).forEach((field) => {
        const raw = cells[indexByField[field]];
        sample[field] = cellValue(raw);
      });
      if (!Number.isFinite(sample.captureS) || !Number.isFinite(sample.rtpS)) continue;
      sample.marker = sample.marker ? 1 : 0;
      samples.push(sample);
    }
    if (!samples.length) return { samples: [], error: "This stream has no per-packet CSV to chart." };
    return { samples: samples, error: "" };
  }

  function isOpus(stream) {
    return ((stream && stream.codec) || "").toLowerCase().indexOf("opus") !== -1;
  }

  // Seconds per RTP timestamp tick. clock_rate is the rtpmap clock (the
  // second field). A named clock wins over a ratio taken from the CSV, which
  // can follow an Opus playback rate instead of the RTP clock. Opus with no
  // SDP still ticks at 48 kHz.
  function secondsPerTimestamp(stream, samples) {
    const named = Number(stream && stream.clock_rate);
    if (named >= 1000) return 1 / named;
    if (isOpus(stream)) return 1 / 48000;
    const rows = samples || [];
    for (let i = 0; i < rows.length; i++) {
      if (rows[i].timestampDelta) {
        const rate = rows[i].rtpDeltaS / rows[i].timestampDelta;
        if (rate > 0 && Number.isFinite(rate)) return rate;
      }
    }
    if (stream && stream.media_kind === "video") return 1 / 90000;
    return 1 / 8000;
  }

  function clockLabel(stream, samples) {
    const hz = Math.round(1 / secondsPerTimestamp(stream, samples));
    return hz + " Hz";
  }

  function rfc3550(samples, secondsPerTs) {
    let jitter = 0;
    const points = [];
    for (let i = 1; i < samples.length; i++) {
      const sample = samples[i];
      const d = sample.interarrivalS / secondsPerTs - sample.timestampDelta;
      jitter += (Math.abs(d) - jitter) / 16;
      points.push({
        x: sample.captureS,
        y: jitter * secondsPerTs * 1000,
        units: jitter,
      });
    }
    return points;
  }

  // A frame ends at a timestamp change or a marker bit, in arrival order.
  function groupFrames(samples) {
    const frames = [];
    let current = null;
    samples.forEach((sample) => {
      if (!current || sample.timestamp !== current.timestamp) {
        if (current) frames.push(current);
        current = {
          timestamp: sample.timestamp,
          rtpS: sample.rtpS,
          first: sample,
          last: sample,
          packets: 1,
          marker: sample.marker,
        };
      } else {
        current.last = sample;
        current.packets += 1;
        current.marker = current.marker || sample.marker;
        current.rtpS = sample.rtpS;
      }
      if (sample.marker) {
        frames.push(current);
        current = null;
      }
    });
    if (current) frames.push(current);
    return frames;
  }

  function framePoints(frames, edge) {
    const arrival = [];
    const expected = [];
    for (let i = 1; i < frames.length; i++) {
      const current = frames[i][edge];
      const previous = frames[i - 1][edge];
      const note = frames[i].packets + " packets in this frame";
      arrival.push({
        x: current.captureS,
        y: (current.captureS - previous.captureS) * 1000,
        note: note,
      });
      expected.push({
        x: current.captureS,
        y: (frames[i].rtpS - frames[i - 1].rtpS) * 1000,
        note: note,
      });
    }
    return { arrival: arrival, expected: expected };
  }

  function median(values) {
    if (!values.length) return null;
    const sorted = values.slice().sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    if (sorted.length % 2) return sorted[mid];
    return (sorted[mid - 1] + sorted[mid]) / 2;
  }

  function robustThreshold(values, k, relativeFloor, absoluteFloor) {
    const finite = values.filter((value) => Number.isFinite(value));
    const center = median(finite);
    if (center === null) return { median: 0, mad: 0, scale: absoluteFloor, threshold: Infinity };
    const mad = median(finite.map((value) => Math.abs(value - center))) || 0;
    const scale = Math.max(mad, Math.abs(center) * relativeFloor, absoluteFloor);
    return { median: center, mad: mad, scale: scale, threshold: center + k * scale };
  }

  function positiveMedian(values) {
    const usable = values.filter((value) => Number.isFinite(value) && value > 0);
    const center = median(usable);
    return center && center > 0 ? center : 0.02;
  }

  function packetObservations(samples, seconds) {
    let jitter = 0;
    const out = [];
    for (let i = 1; i < samples.length; i++) {
      const sample = samples[i];
      if (!Number.isFinite(sample.captureS) || !Number.isFinite(sample.interarrivalS)) continue;
      const timestampDelta = Number.isFinite(sample.timestampDelta) ? sample.timestampDelta : 0;
      const d = sample.interarrivalS / seconds - timestampDelta;
      jitter += (Math.abs(d) - jitter) / 16;
      const rtpDeltaS = timestampDelta * seconds;
      const reorder = timestampDelta < 0;
      out.push({
        index: i,
        captureS: sample.captureS,
        prevCaptureS: samples[i - 1].captureS,
        interarrivalS: sample.interarrivalS,
        rtpDeltaS: rtpDeltaS,
        excessS: reorder ? 0 : sample.interarrivalS - rtpDeltaS,
        rfcMs: jitter * seconds * 1000,
        reorder: reorder,
      });
    }
    out.level = "packet";
    return out;
  }

  function frameObservations(samples, seconds) {
    const frames = groupFrames(samples);
    const out = [];
    let jitter = 0;
    for (let i = 1; i < frames.length; i++) {
      const current = frames[i].last;
      const previous = frames[i - 1].last;
      if (!current || !previous || !Number.isFinite(current.captureS) || !Number.isFinite(previous.captureS)) continue;
      const interarrivalS = current.captureS - previous.captureS;
      const rtpDeltaS = Number.isFinite(frames[i].rtpS) && Number.isFinite(frames[i - 1].rtpS)
        ? frames[i].rtpS - frames[i - 1].rtpS
        : 0;
      const ticks = seconds > 0 ? rtpDeltaS / seconds : 0;
      const d = seconds > 0 ? interarrivalS / seconds - ticks : 0;
      jitter += (Math.abs(d) - jitter) / 16;
      const reorder = rtpDeltaS < 0;
      out.push({
        index: current.index,
        captureS: current.captureS,
        prevCaptureS: previous.captureS,
        interarrivalS: interarrivalS,
        rtpDeltaS: rtpDeltaS,
        excessS: reorder ? 0 : interarrivalS - rtpDeltaS,
        rfcMs: jitter * seconds * 1000,
        reorder: reorder,
      });
    }
    out.level = "frame";
    return out;
  }

  function timingObservations(stream, samples) {
    const seconds = secondsPerTimestamp(stream, samples || []);
    if (stream && stream.media_kind === "video") return frameObservations(samples || [], seconds);
    return packetObservations(samples || [], seconds);
  }

  function packetsLostBetween(samples, startS, endS) {
    let lost = 0;
    const lo = Math.min(startS, endS);
    const hi = Math.max(startS, endS);
    for (let i = 1; i < samples.length; i++) {
      const sample = samples[i];
      if (!(sample.seqGap > 1) || !Number.isFinite(sample.captureS)) continue;
      if (sample.captureS > lo + 1e-9 && sample.captureS <= hi + 1e-6) lost += sample.seqGap - 1;
    }
    return lost;
  }

  function detectCongestion(stream, samples, thresholds) {
    const observations = timingObservations(stream, samples);
    if (observations.length < thresholds.minObservations) {
      return { events: [], level: observations.level, intervalS: positiveMedian(observations.map((obs) => obs.interarrivalS)) };
    }
    const ia = robustThreshold(
      observations.map((obs) => obs.interarrivalS),
      thresholds.interarrivalK,
      thresholds.interarrivalRelativeFloor,
      thresholds.interarrivalAbsoluteFloorS,
    );
    const ex = robustThreshold(
      observations.filter((obs) => !obs.reorder).map((obs) => obs.excessS),
      thresholds.excessK,
      thresholds.excessRelativeFloor,
      thresholds.excessAbsoluteFloorS,
    );
    const rfc = robustThreshold(
      observations.map((obs) => obs.rfcMs),
      thresholds.jitterK,
      thresholds.jitterRelativeFloor,
      thresholds.jitterAbsoluteFloorMs,
    );
    const intervalS = positiveMedian(observations.map((obs) => obs.interarrivalS));
    const mergeGap = Math.max(thresholds.mergeFloorS, thresholds.mergeIntervals * intervalS);
    const spikes = [];
    observations.forEach((obs, index) => {
      const signals = [];
      const late = !obs.reorder
        && obs.interarrivalS > ia.threshold
        && obs.excessS > ex.threshold;
      if (late) signals.push("interarrival");
      if (obs.rfcMs > rfc.threshold) signals.push("jitter");
      if (signals.length) spikes.push({ index: index, obs: obs, signals: signals });
    });
    const events = [];
    let group = [];
    function flush() {
      if (!group.length) return;
      const first = group[0];
      const last = group[group.length - 1];
      let startS = first.obs.prevCaptureS;
      let endS = last.obs.captureS;
      if (endS < startS) {
        const swap = startS;
        startS = endS;
        endS = swap;
      }
      if (endS - startS < 1e-6) endS = startS + 0.001;
      let peakJitterMs = 0;
      let peakInterarrivalMs = 0;
      const signals = [];
      for (let i = first.index; i <= last.index; i++) {
        const obs = observations[i];
        if (obs.rfcMs > peakJitterMs) peakJitterMs = obs.rfcMs;
        if (obs.interarrivalS * 1000 > peakInterarrivalMs) peakInterarrivalMs = obs.interarrivalS * 1000;
      }
      group.forEach((spike) => {
        spike.signals.forEach((signal) => {
          if (signals.indexOf(signal) === -1) signals.push(signal);
        });
      });
      events.push({
        kind: "congestion",
        startS: startS,
        endS: endS,
        peakJitterMs: peakJitterMs,
        peakInterarrivalMs: peakInterarrivalMs,
        lostPackets: packetsLostBetween(samples, startS, endS),
        signals: signals,
      });
      group = [];
    }
    spikes.forEach((spike) => {
      if (!group.length) {
        group.push(spike);
        return;
      }
      const previous = group[group.length - 1];
      if (spike.obs.prevCaptureS <= previous.obs.captureS + mergeGap) group.push(spike);
      else {
        flush();
        group.push(spike);
      }
    });
    flush();
    return { events: events, level: observations.level, intervalS: intervalS };
  }

  function detectLossBursts(samples, intervalS, thresholds) {
    const gaps = [];
    const rows = samples || [];
    for (let i = 1; i < rows.length; i++) {
      const gap = rows[i].seqGap;
      if (!(gap > 1) || !Number.isFinite(rows[i].captureS) || !Number.isFinite(rows[i - 1].captureS)) continue;
      gaps.push({
        captureS: rows[i].captureS,
        prevCaptureS: rows[i - 1].captureS,
        lost: gap - 1,
        gap: gap,
      });
    }
    const mergeGap = Math.max(thresholds.lossMergeFloorS, thresholds.lossMergeIntervals * (intervalS > 0 ? intervalS : 0.02));
    const bursts = [];
    let current = null;
    function commit() {
      if (!current) return;
      if (current.burstLength >= thresholds.lossMinPackets) {
        if (current.endS < current.startS) {
          const swap = current.startS;
          current.startS = current.endS;
          current.endS = swap;
        }
        if (current.endS - current.startS < 1e-6) current.endS = current.startS + 0.001;
        current.lostPackets = current.burstLength;
        bursts.push(current);
      }
      current = null;
    }
    gaps.forEach((gap) => {
      if (current && gap.prevCaptureS <= current.endS + mergeGap) {
        current.endS = Math.max(current.endS, gap.captureS);
        current.burstLength += gap.lost;
        current.burstCount += 1;
        current.peakGap = Math.max(current.peakGap, gap.gap);
      } else {
        commit();
        current = {
          kind: "loss",
          startS: gap.prevCaptureS,
          endS: gap.captureS,
          burstLength: gap.lost,
          burstCount: 1,
          peakGap: gap.gap,
          lostPackets: gap.lost,
        };
      }
    });
    commit();
    return bursts;
  }

  function highlightedLoss(samples, events) {
    let lost = 0;
    const rows = samples || [];
    for (let i = 1; i < rows.length; i++) {
      const sample = rows[i];
      if (!(sample.seqGap > 1) || !Number.isFinite(sample.captureS)) continue;
      const inside = events.some((event) => sample.captureS > event.startS + 1e-9 && sample.captureS <= event.endS + 1e-6);
      if (inside) lost += sample.seqGap - 1;
    }
    return lost;
  }

  function formatSummaryText(summary) {
    if (!summary.congestionCount && !summary.lossBurstCount) return "No congestion events or loss bursts.";
    const loss = summary.lossBurstCount + " loss "
      + (summary.lossBurstCount === 1 ? "burst" : "bursts")
      + " · loss " + summary.lossPercent.toFixed(1) + "%";
    if (!summary.congestionCount) return "No congestion events · " + loss;
    return summary.congestionCount + " congestion "
      + (summary.congestionCount === 1 ? "event" : "events")
      + " · " + formatDuration(summary.durationS) + " total · worst peak " + formatMs(summary.worstPeakJitterMs)
      + " · worst inter-arrival " + formatMs(summary.worstInterarrivalMs)
      + " · " + loss;
  }

  function detectEvents(stream, samples, thresholds) {
    const rules = thresholds || EVENT_THRESHOLDS;
    const rows = samples || [];
    const congestion = detectCongestion(stream || {}, rows, rules);
    const loss = detectLossBursts(rows, congestion.intervalS, rules);
    const events = congestion.events.concat(loss).sort((a, b) => a.startS - b.startS || (a.kind === b.kind ? 0 : a.kind === "congestion" ? -1 : 1));
    let durationS = 0;
    let worstPeakJitterMs = null;
    let worstInterarrivalMs = null;
    congestion.events.forEach((event) => {
      durationS += Math.max(0, event.endS - event.startS);
      if (worstPeakJitterMs === null || event.peakJitterMs > worstPeakJitterMs) worstPeakJitterMs = event.peakJitterMs;
      if (worstInterarrivalMs === null || event.peakInterarrivalMs > worstInterarrivalMs) worstInterarrivalMs = event.peakInterarrivalMs;
    });
    const lostPackets = highlightedLoss(rows, events);
    const receivedPackets = rows.length;
    const lossPercent = receivedPackets + lostPackets > 0 ? (100 * lostPackets) / (receivedPackets + lostPackets) : 0;
    const summary = {
      congestionCount: congestion.events.length,
      durationS: durationS,
      worstPeakJitterMs: worstPeakJitterMs,
      worstInterarrivalMs: worstInterarrivalMs,
      lossBurstCount: loss.length,
      lostPackets: lostPackets,
      receivedPackets: receivedPackets,
      lossPercent: lossPercent,
      timingLevel: congestion.level,
    };
    return {
      congestion: congestion.events,
      loss: loss,
      events: events,
      summary: summary,
      summaryText: formatSummaryText(summary),
    };
  }

  function eventBands(detected) {
    return (detected.events || []).map((event) => {
      const style = EVENT_STYLES[event.kind] || { color: COLOR.congestionBand, swatch: "#b45309", label: event.kind || "Event" };
      return {
        x0: event.startS,
        x1: event.endS,
        color: style.color,
        swatch: style.swatch,
        label: style.label,
        kind: event.kind,
      };
    });
  }

  function focusWindow(event) {
    const span = Math.max(event.endS - event.startS, 0.02);
    const pad = Math.max(span * 0.6, 0.04);
    return { x0: event.startS - pad, x1: event.endS + pad };
  }

  // Gaps from the mitigation report whose revealing packet falls in a loss burst.
  function lossRecoveryForEvent(event, mitigation) {
    if (!mitigation || !event || event.kind !== "loss") return null;
    let lost = 0;
    let recovered = 0;
    let residual = 0;
    let late = 0;
    (mitigation.gaps || []).forEach((gap) => {
      const t = Number(gap.t);
      if (!(t > event.startS + 1e-9 && t <= event.endS + 1e-6)) return;
      lost += Number(gap.lost) || 0;
      recovered += Number(gap.recovered) || 0;
      residual += Number(gap.residual) || 0;
      late += Number(gap.late) || 0;
    });
    if (!lost) return null;
    return { lost: lost, recovered: recovered, residual: residual, late: late };
  }

  function burstRecoverySummary(detected, mitigation) {
    if (!mitigation) return "";
    let lost = 0;
    let recovered = 0;
    let residual = 0;
    (detected.loss || []).forEach((event) => {
      const extra = lossRecoveryForEvent(event, mitigation);
      if (!extra) return;
      lost += extra.lost;
      recovered += extra.recovered;
      residual += extra.residual;
    });
    if (!lost) return "";
    return "burst packets recovered " + recovered + " of " + lost + ", residual " + residual;
  }

  function formatEventLabel(event, mitigation) {
    const span = event.startS.toFixed(3) + "–" + event.endS.toFixed(3) + " s";
    if (event.kind === "loss") {
      const gaps = event.burstCount === 1 ? "1 gap" : event.burstCount + " gaps";
      let text = "Loss burst " + span + " · " + event.burstLength + " packets · " + gaps;
      const extra = lossRecoveryForEvent(event, mitigation);
      if (extra) text += " · recovered " + extra.recovered + " · residual " + extra.residual;
      return text;
    }
    let via = "inter-arrival";
    if (event.signals && event.signals.indexOf("interarrival") !== -1 && event.signals.indexOf("jitter") !== -1) via = "inter-arrival and jitter";
    else if (event.signals && event.signals.indexOf("jitter") !== -1) via = "jitter";
    return "Congestion " + span
      + " · peak jitter " + formatMs(event.peakJitterMs)
      + " · inter-arrival " + formatMs(event.peakInterarrivalMs)
      + " · " + via
      + " · " + event.lostPackets + " lost";
  }

  function renderEventList(detected, mitigation, onSelect) {
    const box = document.createElement("div");
    box.className = "chart-events";
    const summary = document.createElement("p");
    summary.className = "chart-event-summary";
    const burstNote = burstRecoverySummary(detected, mitigation);
    summary.textContent = detected.summaryText + (burstNote ? " · " + burstNote : "");
    box.appendChild(summary);
    const buttons = [];
    if (detected.events.length) {
      const hint = document.createElement("p");
      hint.className = "chart-event-hint";
      hint.textContent = "Click an event to zoom the charts to it. Reset view, double-click, a drag across the plot, or zooming while the chart is active clears that zoom.";
      const list = document.createElement("ul");
      detected.events.forEach((event, index) => {
        const item = document.createElement("li");
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = formatEventLabel(event, mitigation);
        button.setAttribute("aria-pressed", "false");
        button.addEventListener("click", () => onSelect(index));
        buttons.push(button);
        item.appendChild(button);
        list.appendChild(item);
      });
      box.append(hint, list);
    }
    return {
      element: box,
      setSelected(index) {
        buttons.forEach((button, buttonIndex) => {
          button.setAttribute("aria-pressed", buttonIndex === index ? "true" : "false");
        });
      },
    };
  }

  function formatMs(value) {
    if (!Number.isFinite(value)) return "n/a";
    return value.toFixed(1) + " ms";
  }

  function formatDuration(seconds) {
    if (!Number.isFinite(seconds) || seconds <= 0) return "0 ms";
    if (seconds < 1) return Math.round(seconds * 1000) + " ms";
    return seconds.toFixed(2) + " s";
  }

  function appliesToMedia(kinds) {
    return function (stream) {
      const kind = stream && stream.media_kind;
      if (!kind) return true;
      return kinds.indexOf(kind) !== -1;
    };
  }

  function sequenceClass(gap) {
    if (gap > 1) return "loss";
    if (gap === 0) return "duplicate";
    if (gap < 0) return "reorder";
    return "inOrder";
  }

  function buildClockChart(stream, samples) {
    const last = samples[samples.length - 1];
    const endMs = (last.captureS - last.rtpS) * 1000;
    const rtp = samples.map((sample) => ({ x: sample.captureS, y: sample.rtpS }));
    const diff = samples.map((sample) => ({
      x: sample.captureS,
      y: (sample.captureS - sample.rtpS) * 1000,
    }));
    const plots = [
      {
        xLabel: "Capture time (s)",
        yLabel: "RTP time (s)",
        guides: [{ type: "identity", label: "y = x" }],
        series: [{ name: "RTP time", color: COLOR.rtp, kind: "line", points: rtp }],
      },
      {
        xLabel: "Capture time (s)",
        yLabel: "Capture - RTP (ms)",
        guides: [{ type: "horizontal", y: 0, label: "zero" }],
        series: [{ name: "Capture - RTP", color: COLOR.diff, kind: "line", points: diff }],
      },
    ];
    const bands = eventBands(detectEvents(stream, samples));
    plots.forEach((plot) => { plot.bands = bands; });
    return {
      summary: "RTP clock " + clockLabel(stream, samples) + " · capture - RTP at the end is " + formatMs(endMs),
      caption: "RTP time is the unwrapped timestamp minus the first timestamp, divided by the RTP clock. Opus is always 48 kHz, including when the audio rate or channel count differs. The dashed line is capture time = RTP time. The lower plot is capture time minus RTP time; a climb there is the capture clock pulling ahead of RTP, which is usually the machine and not the media clock. Amber and red bands are the congestion events and loss bursts listed above the tabs.",
      plots: plots,
    };
  }

  function buildSequenceChart(stream, samples) {
    const buckets = { inOrder: [], loss: [], reorder: [], duplicate: [] };
    let lost = 0;
    let outOfOrder = 0;
    let duplicates = 0;
    let inOrder = 0;
    for (let i = 1; i < samples.length; i++) {
      const sample = samples[i];
      const gap = sample.seqGap;
      const kind = sequenceClass(gap);
      const fromExpected = gap - 1;
      let note = "in order";
      if (kind === "loss") {
        lost += gap - 1;
        note = (gap - 1) + " lost";
      } else if (kind === "duplicate") {
        duplicates += 1;
        note = "duplicate of sequence " + sample.sequence;
      } else if (kind === "reorder") {
        outOfOrder += 1;
        note = "out of order, sequence " + sample.sequence;
      } else inOrder += 1;
      buckets[kind].push({
        x: sample.captureS,
        y: fromExpected,
        note: note,
      });
    }
    const series = [
      { name: "In order", color: COLOR.inOrder, kind: "markers", points: buckets.inOrder },
      { name: "Lost", color: COLOR.loss, kind: "stems", points: buckets.loss },
      { name: "Out of order", color: COLOR.reorder, kind: "stems", points: buckets.reorder },
      { name: "Duplicate", color: COLOR.duplicate, kind: "stems", points: buckets.duplicate },
    ];
    const plots = [
      {
        xLabel: "Capture time (s)",
        yLabel: "Delta from expected",
        guides: [{ type: "horizontal", y: 0 }],
        series: series,
        bands: eventBands(detectEvents(stream, samples)),
      },
    ];
    return {
      summary: "Lost " + lost + " · Out of order " + outOfOrder + " · Duplicates " + duplicates,
      caption: "Each point is this sequence number minus the next one that was expected. 0 was in order. A positive point is that many lost packets. A negative point is out of order, and a duplicate of the previous packet sits at -1. The 16-bit wrap is the one already applied in the Sequence Gap column. Amber bands mark congestion. Red bands mark a loss burst of at least two packets.",
      counts: { lost: lost, outOfOrder: outOfOrder, duplicates: duplicates, inOrder: inOrder },
      plots: plots,
    };
  }

  function buildJitterChart(stream, samples) {
    const seconds = secondsPerTimestamp(stream, samples);
    const arrival = [];
    for (let i = 1; i < samples.length; i++) {
      arrival.push({
        x: samples[i].captureS,
        y: samples[i].interarrivalS * 1000,
      });
    }
    const rfc = rfc3550(samples, seconds);
    const arrivalValues = arrival.map((point) => point.y);
    const packetPlots = arrival.length ? [
      {
        xLabel: "Capture time (s)",
        yLabel: "Inter-arrival (ms)",
        series: [{ name: "Inter-arrival", color: COLOR.arrival, kind: "line", points: arrival }],
      },
      {
        xLabel: "Capture time (s)",
        yLabel: "RFC 3550 (ms)",
        series: [{ name: "RFC 3550 jitter", color: COLOR.rfc, kind: "line", points: rfc }],
      },
    ] : [];
    const modes = [
      {
        id: "packets",
        label: "Packets",
        plots: packetPlots,
      },
    ];
    let frameSummary = "";
    if (stream && stream.media_kind === "video") {
      const frames = groupFrames(samples);
      const ends = framePoints(frames, "last");
      frameSummary = " · " + frames.length + " frames, median frame gap " + formatMs(median(ends.arrival.map((point) => point.y)));
      modes.push({
        id: "frames",
        label: "Frames",
        plots: ends.arrival.length ? [{
          xLabel: "Capture time (s)",
          yLabel: "Frame interval (ms)",
          series: [
            { name: "Frame inter-arrival", color: COLOR.arrival, kind: "line", points: ends.arrival },
            { name: "RTP frame interval", color: COLOR.expected, kind: "line", dash: [5, 4], points: ends.expected },
          ],
        }] : [],
      });
    }
    const videoNote = stream && stream.media_kind === "video"
      ? " Video packets of one frame arrive together, so the Frames view groups them. A frame ends when the timestamp changes or the marker bit is set, and the gap is measured on the last packet of each frame. The dashed line is the RTP timestamp gap for that same pair of frames. Congestion on video is judged from those frame intervals, so the packet comb is not a spike. Amber bands are those windows and red bands are loss bursts."
      : " Amber bands are intervals where the inter-arrival or the RFC 3550 trace rises above this stream's own baseline. Red bands are loss bursts.";
    const bands = eventBands(detectEvents(stream, samples));
    modes.forEach((mode) => {
      (mode.plots || []).forEach((plot) => { plot.bands = bands; });
    });
    return {
      summary: "Median packet gap " + formatMs(median(arrivalValues)) + frameSummary,
      caption: "Inter-arrival is the capture-time gap since the previous packet. RFC 3550 jitter is the smoothed estimate from those gaps and the timestamp deltas, using the same running formula as the summary, drawn on its own scale so a few milliseconds of jitter is not flattened by the packet period." + videoNote,
      modes: modes,
    };
  }

  registerChart({
    id: "rtp-vs-capture",
    title: "RTP vs capture",
    appliesTo: appliesToMedia(["audio", "video"]),
    build: buildClockChart,
  });

  registerChart({
    id: "sequence-gaps",
    title: "Sequence gaps",
    appliesTo: appliesToMedia(["audio", "video"]),
    build: buildSequenceChart,
  });

  registerChart({
    id: "jitter",
    title: "Jitter",
    appliesTo: appliesToMedia(["audio", "video"]),
    build: buildJitterChart,
  });

  function isFecTechnique(technique) {
    return technique === "fec" || technique === "FlexFEC";
  }

  function recoveryMarkers(report, technique, lateOnly) {
    const series = report.series || [];
    return (report.recoveries || []).filter((item) => {
      if (lateOnly) return !!item.late;
      if (item.late) return false;
      if (technique === "fec") return isFecTechnique(item.technique);
      return item.technique === technique;
    }).map((item) => {
      let y = 0;
      series.forEach((point) => {
        if (Number(point.t) <= Number(item.t) + 1e-9) y = Number(point.wire) || 0;
      });
      const delayMs = (Number(item.delay_s) || 0) * 1000;
      return {
        x: Number(item.t) || 0,
        y: y,
        note: (item.technique || "recovery") + " seq " + item.seq + " · " + delayMs.toFixed(1) + " ms from " + (item.basis || "loss") + (item.late ? " · late" : ""),
      };
    });
  }

  const kDefaultPlayoutWindowS = 0.2;

  function rtxDelayPoints(report) {
    const windowS = Number(report.playout_window_s) > 0 ? Number(report.playout_window_s) : kDefaultPlayoutWindowS;
    const delays = (report.rtx_delays_s || []).map(Number).filter((value) => Number.isFinite(value) && value >= 0);
    const binS = 0.02;
    const span = Math.max(windowS, delays.reduce((max, value) => Math.max(max, value), 0), binS);
    const bins = Math.max(1, Math.ceil((span + 1e-9) / binS));
    const counts = new Array(bins).fill(0);
    delays.forEach((delay) => {
      let index = Math.floor(delay / binS);
      if (index < 0) index = 0;
      if (index >= bins) index = bins - 1;
      counts[index] += 1;
    });
    return {
      windowS: windowS,
      points: counts.map((count, index) => ({
        x: (index + 0.5) * binS * 1000,
        y: count,
        note: count + (count === 1 ? " RTX packet" : " RTX packets"),
      })),
    };
  }

  function buildMitigationChart(stream, samples) {
    const report = stream && stream.mitigation;
    const detected = detectEvents(stream || {}, samples || []);
    const bands = eventBands(detected);
    if (!report || !Array.isArray(report.series)) {
      return {
        summary: "No mitigation report on this stream.",
        caption: "Loss mitigation is a separate report on the process result. The per-packet CSV columns are unchanged.",
        plots: [{
          xLabel: "Capture time (s)",
          yLabel: "Cumulative packets",
          series: [{ name: "Wire loss", color: COLOR.wire, kind: "line", points: [{ x: 0, y: 0 }] }],
        }],
      };
    }
    const wire = report.series.map((point) => ({ x: Number(point.t) || 0, y: Number(point.wire) || 0 }));
    const residual = report.series.map((point) => ({ x: Number(point.t) || 0, y: Number(point.residual) || 0 }));
    const delay = rtxDelayPoints(report);
    const burst = burstRecoverySummary(detected, report);
    const windowMs = Math.round(delay.windowS * 1000);
    const repairMs = report.flexfec_repair_window ? Math.round(Number(report.flexfec_repair_window_s) * 1000) : null;
    const windowClause = repairMs == null
      ? "inside " + windowMs + " ms"
      : "inside " + windowMs + " ms, while FlexFEC uses the SDP repair-window of " + repairMs + " ms";
    const summary = "Wire loss " + (report.wire_lost || 0)
      + " · residual " + (report.residual_lost || 0)
      + " · RTX " + (report.recovered_rtx || 0)
      + " · RED " + (report.recovered_red || 0)
      + " · FEC " + (report.recovered_fec || 0)
      + " · LBRR " + (report.recovered_lbrr || 0)
      + " · late " + (report.late_recoveries || 0)
      + " · NACKs " + (report.nack_requests || 0)
      + (burst ? " · " + burst : "");
    const notes = (report.notes || []).join(" ");
    return {
      summary: summary,
      caption: "The red line is packets lost on the wire. The green line is what is still lost after RTX, RED, ULPFEC, FlexFEC, and Opus LBRR recoveries that arrived " + windowClause + ". Markers sit on the wire-loss line when a recovery arrives. RTX delay is from the NACK that named the sequence, or from the packet that revealed the gap when there was no NACK. Teal markers are ULPFEC and FlexFEC. Rose markers are Opus LBRR, a low-bitrate copy of the previous frame, separate from full-fidelity FEC. " + notes,
      modes: [
        {
          id: "loss",
          label: "Loss",
          plots: [{
            xLabel: "Capture time (s)",
            yLabel: "Cumulative packets",
            bands: bands,
            series: [
              { name: "Wire loss", color: COLOR.wire, kind: "line", points: wire.length ? wire : [{ x: 0, y: 0 }] },
              { name: "After recovery", color: COLOR.residual, kind: "line", points: residual.length ? residual : [{ x: 0, y: 0 }] },
              { name: "RTX", color: COLOR.rtx, kind: "markers", points: recoveryMarkers(report, "rtx", false) },
              { name: "RED", color: COLOR.red, kind: "markers", points: recoveryMarkers(report, "red", false) },
              { name: "FEC", color: COLOR.fec, kind: "markers", points: recoveryMarkers(report, "fec", false) },
              { name: "LBRR", color: COLOR.lbrr, kind: "markers", points: recoveryMarkers(report, "LBRR", false) },
              { name: "Late", color: COLOR.late, kind: "markers", points: recoveryMarkers(report, "", true) },
            ],
          }],
        },
        {
          id: "rtx-delay",
          label: "RTX delay",
          plots: [{
            xLabel: "Delay (ms)",
            yLabel: "RTX packets",
            guides: [{ type: "vertical", x: windowMs, label: "Playout window" }],
            series: [{ name: "RTX delay", color: COLOR.rtx, kind: "stems", points: delay.points }],
          }],
        },
      ],
    };
  }

  registerChart({
    id: "mitigation",
    title: "Mitigation",
    appliesTo: appliesToMedia(["audio", "video"]),
    build: buildMitigationChart,
  });

  function buildRtcpChart(stream) {
    const report = stream && stream.rtcp;
    const markers = report && Array.isArray(report.markers) ? report.markers : [];
    if (!report) {
      return {
        summary: "No RTCP report on this stream.",
        caption: "RTCP is a separate report on the process result. The per-packet CSV columns are unchanged.",
        plots: [{
          xLabel: "Capture time (s)",
          yLabel: "RTT (s)",
          series: [{ name: "RTT", color: COLOR.rtp, kind: "markers", points: [] }],
        }],
      };
    }
    const rtt = markers.filter((marker) => marker.kind === "rtt").map((marker) => ({
      x: Number(marker.time_seconds) || 0,
      y: Number(marker.rtt_seconds) || 0,
      note: "RTT " + String(marker.rtt_seconds) + " s",
    }));
    const keyframes = markers.filter((marker) => marker.kind === "pli" || marker.kind === "fir").map((marker) => ({
      x: Number(marker.time_seconds) || 0,
      y: 0,
      note: marker.kind.toUpperCase(),
    }));
    const nacks = markers.filter((marker) => marker.kind === "nack").map((marker) => ({
      x: Number(marker.time_seconds) || 0,
      y: 0,
      note: marker.detail || "NACK",
    }));
    const summary = "SR " + (report.sender_reports || 0)
      + " · RR " + (report.receiver_reports || 0)
      + " · PLI " + (report.pli || 0)
      + " · FIR " + (report.fir || 0)
      + " · NACK " + (report.nack || 0)
      + (report.have_rtt ? " · RTT " + Number(report.rtt_last_seconds).toFixed(6) + " s" : "");
    return {
      summary: summary,
      caption: "RTT points are RFC 3550 round-trip times from a receiver report that echoes a sender report. Keyframe markers are PLI and FIR. NACK markers are Generic NACK packets for this SSRC. Times are seconds since the first packet of the capture.",
      plots: [{
        xLabel: "Capture time (s)",
        yLabel: "RTT (s)",
        series: [
          { name: "RTT", color: COLOR.rtp, kind: "markers", points: rtt },
          { name: "Keyframe request", color: COLOR.loss, kind: "markers", points: keyframes },
          { name: "NACK", color: COLOR.reorder, kind: "markers", points: nacks },
        ],
      }],
    };
  }

  registerChart({
    id: "rtcp",
    title: "RTCP",
    appliesTo: appliesToMedia(["audio", "video"]),
    build: buildRtcpChart,
  });

  function renderer() {
    if (typeof module === "object" && module.exports) return require("./chart.js");
    return root.RtpChart;
  }

  function mount(container, stream) {
    const section = document.createElement("section");
    section.className = "stream-charts";
    const heading = document.createElement("h3");
    heading.textContent = "Charts";
    section.appendChild(heading);
    const parsed = parseStreamCsv(stream && stream.csv);
    if (parsed.error) {
      const note = document.createElement("p");
      note.className = "note";
      note.textContent = parsed.error;
      section.appendChild(note);
      container.appendChild(section);
      return;
    }
    const charts = chartsFor(stream || {});
    if (!charts.length) {
      const note = document.createElement("p");
      note.className = "note";
      note.textContent = "No charts apply to this stream.";
      section.appendChild(note);
      container.appendChild(section);
      return;
    }
    const detected = detectEvents(stream || {}, parsed.samples);
    let focus = null;
    let tabIndex = 0;
    let eventList = null;
    function clearFocus() {
      focus = null;
      if (eventList) eventList.setSelected(-1);
    }
    eventList = renderEventList(detected, (stream || {}).mitigation, (index) => {
      focus = focusWindow(detected.events[index]);
      eventList.setSelected(index);
      show(tabIndex);
    });
    const tabs = document.createElement("div");
    tabs.className = "chart-tabs";
    tabs.setAttribute("role", "tablist");
    const panel = document.createElement("div");
    panel.className = "chart-panel";
    section.append(eventList.element, tabs, panel);
    container.appendChild(section);
    let current = null;
    function show(index) {
      tabIndex = index;
      if (current && current.destroy) current.destroy();
      current = null;
      Array.from(tabs.children).forEach((button, buttonIndex) => {
        button.setAttribute("aria-selected", buttonIndex === index ? "true" : "false");
      });
      panel.replaceChildren();
      try {
        const model = charts[index].build(stream || {}, parsed.samples);
        if (focus) model.focus = { x0: focus.x0, x1: focus.x1 };
        model.onReset = clearFocus;
        model.onViewChange = clearFocus;
        current = renderer().mountChart(panel, model);
      } catch (error) {
        const note = document.createElement("p");
        note.className = "note";
        note.textContent = error.message;
        panel.appendChild(note);
      }
    }
    charts.forEach((definition, index) => {
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.id = definition.id;
      button.textContent = definition.title;
      button.setAttribute("role", "tab");
      button.addEventListener("click", () => show(index));
      tabs.appendChild(button);
    });
    show(0);
  }

  return {
    registerChart: registerChart,
    unregisterChart: unregisterChart,
    chartsFor: chartsFor,
    parseStreamCsv: parseStreamCsv,
    secondsPerTimestamp: secondsPerTimestamp,
    groupFrames: groupFrames,
    framePoints: framePoints,
    rfc3550: rfc3550,
    timingObservations: timingObservations,
    detectEvents: detectEvents,
    lossRecoveryForEvent: lossRecoveryForEvent,
    burstRecoverySummary: burstRecoverySummary,
    eventThresholds: EVENT_THRESHOLDS,
    focusWindow: focusWindow,
    mount: mount,
    columnFields: COLUMN_FIELDS,
  };
});
