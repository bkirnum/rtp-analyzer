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
// A plot series kind is "line", "markers", or "stems". Set model.modes to
// [{ id, label, plots }] when one chart has more than one view (the jitter
// chart does this for video frames). Registering an id that already exists
// replaces that chart.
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

  function formatMs(value) {
    if (!Number.isFinite(value)) return "n/a";
    return value.toFixed(1) + " ms";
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
    return {
      summary: "RTP clock " + clockLabel(stream, samples) + " · capture - RTP at the end is " + formatMs(endMs),
      caption: "RTP time is the unwrapped timestamp minus the first timestamp, divided by the RTP clock. Opus is always 48 kHz, including when the audio rate or channel count differs. The dashed line is capture time = RTP time. The lower plot is capture time minus RTP time; a climb there is the capture clock pulling ahead of RTP, which is usually the machine and not the media clock.",
      plots: [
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
      ],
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
    return {
      summary: "Lost " + lost + " · Out of order " + outOfOrder + " · Duplicates " + duplicates,
      caption: "Each point is this sequence number minus the next one that was expected. 0 was in order. A positive point is that many lost packets. A negative point is out of order, and a duplicate of the previous packet sits at -1. The 16-bit wrap is the one already applied in the Sequence Gap column.",
      counts: { lost: lost, outOfOrder: outOfOrder, duplicates: duplicates, inOrder: inOrder },
      plots: [
        {
          xLabel: "Capture time (s)",
          yLabel: "Delta from expected",
          guides: [{ type: "horizontal", y: 0 }],
          series: series,
        },
      ],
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
      ? " Video packets of one frame arrive together, so the Frames view groups them. A frame ends when the timestamp changes or the marker bit is set, and the gap is measured on the last packet of each frame. The dashed line is the RTP timestamp gap for that same pair of frames."
      : "";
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
    const tabs = document.createElement("div");
    tabs.className = "chart-tabs";
    tabs.setAttribute("role", "tablist");
    const panel = document.createElement("div");
    panel.className = "chart-panel";
    section.append(tabs, panel);
    container.appendChild(section);
    let current = null;
    function show(index) {
      if (current && current.destroy) current.destroy();
      current = null;
      Array.from(tabs.children).forEach((button, buttonIndex) => {
        button.setAttribute("aria-selected", buttonIndex === index ? "true" : "false");
      });
      panel.replaceChildren();
      try {
        const model = charts[index].build(stream || {}, parsed.samples);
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
    mount: mount,
    columnFields: COLUMN_FIELDS,
  };
});
