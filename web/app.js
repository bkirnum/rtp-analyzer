// Browser detect screen.
// The pcap stays in this page. createRtpDetect comes from rtp_detect.js.

const CODECS = [
  "PCMU/8000",
  "PCMA/8000",
  "G722/8000",
  "G729/8000",
  "G723/8000",
  "GSM/8000",
  "AMR/8000",
  "AMR-WB/16000",
  "opus/48000",
  "opus/48000/2",
  "telephone-event/8000",
  "iLBC/8000",
  "speex/16000",
  "H263/90000",
  "H264/90000",
  "VP8/90000",
  "VP9/90000",
];

const statusEl = document.querySelector("#status");
const summaryEl = document.querySelector("#summary");
const rowsEl = document.querySelector("#rows");
const exportButton = document.querySelector("#export");
const processButton = document.querySelector("#process");
const resultsEl = document.querySelector("#results");

let engine = null;
let candidates = [];
let captureBytes = null;

function setStatus(text) {
  statusEl.textContent = text;
}

function codecChoices(candidate) {
  const choices = [""];
  const sdp = candidate.codec_source === "sdp" ? candidate.codec : "";
  if (sdp && !CODECS.includes(sdp)) choices.push(sdp);
  return choices.concat(CODECS);
}

function payloadText(candidate) {
  if (!candidate.payload_types.length) return "";
  return candidate.payload_types.map((item) => item.pt).join(", ");
}

function flagText(candidate) {
  return candidate.flags.map((flag) => flag.name).join(", ");
}

function render(result) {
  candidates = result.candidates || [];
  rowsEl.replaceChildren();
  summaryEl.textContent =
    result.packets_read + " packets, " +
    result.sip_packets + " SIP, " +
    result.rtp_packets + " RTP, " +
    candidates.length + " rows";

  candidates.forEach((candidate, index) => {
    const tr = document.createElement("tr");
    if (candidate.suspicious) tr.className = "suspicious";

    const keep = document.createElement("input");
    keep.type = "checkbox";
    keep.checked = !!candidate.selected_by_default;
    keep.dataset.index = String(index);

    const select = document.createElement("select");
    select.dataset.index = String(index);
    codecChoices(candidate).forEach((codec) => {
      const option = document.createElement("option");
      option.value = codec;
      option.textContent = codec || "choose codec";
      select.appendChild(option);
    });
    if (candidate.codec_source === "sdp" && candidate.codec) select.value = candidate.codec;

    const cells = [
      keep,
      candidate.key,
      candidate.src_ip + ":" + candidate.src_port,
      candidate.dst_ip + ":" + candidate.dst_port,
      candidate.ssrc || "",
      payloadText(candidate),
      candidate.codec_source === "sdp" ? candidate.codec : "",
      select,
      String(candidate.packet_count),
      flagText(candidate),
    ];
    cells.forEach((value, cellIndex) => {
      const td = document.createElement("td");
      if (cellIndex === 1) td.className = "key";
      if (cellIndex === 4) td.className = "ssrc";
      if (value instanceof Node) td.appendChild(value);
      else td.textContent = value;
      tr.appendChild(td);
    });
    rowsEl.appendChild(tr);
  });
  exportButton.disabled = candidates.length === 0;
  processButton.disabled = candidates.length === 0;
  resultsEl.replaceChildren();
}

function selectionJson() {
  const streams = [];
  rowsEl.querySelectorAll("tr").forEach((row) => {
    const box = row.querySelector("input[type=checkbox]");
    if (!box.checked) return;
    const index = Number(box.dataset.index);
    const codec = row.querySelector("select").value;
    const item = { key: candidates[index].key };
    if (codec) item.codec = codec;
    streams.push(item);
  });
  return JSON.stringify({ streams: streams }, null, 2) + "\n";
}

function mallocCopy(bytes) {
  const ptr = engine._malloc(bytes.length);
  const heap = engine.HEAPU8 || new Uint8Array(engine.wasmMemory.buffer);
  heap.set(bytes, ptr);
  return ptr;
}

async function detectBytes(bytes) {
  captureBytes = bytes;
  const ptr = mallocCopy(bytes);
  const outPtr = engine._rtp_detect_json(ptr, bytes.length);
  const text = engine.UTF8ToString(outPtr);
  engine._free(outPtr);
  engine._free(ptr);
  const result = JSON.parse(text);
  if (result.error) throw new Error(result.error);
  render(result);
  setStatus("Detected " + result.candidates.length + " rows.");
  if (new URLSearchParams(location.search).get("process") === "1") processSelection();
}

function formatNumber(value, digits) {
  return Number(value).toFixed(digits);
}

function downloadBlob(filename, blob) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function decodeBase64(text) {
  const binary = atob(text || "");
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function addStat(list, label, value) {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = value;
  list.append(dt, dd);
}

function renderResults(documentResult) {
  resultsEl.replaceChildren();
  const note = document.createElement("p");
  note.className = "note";
  note.textContent = "Each stream has charts of the same per-packet columns as its CSV. Audio streams also decode to WAV. G.711 uses the built-in tables and matches native rtp_process. Other audio uses the LGPL FFmpeg build. Video stays a chart, a CSV, and a payload download.";
  resultsEl.appendChild(note);
  (documentResult.streams || []).forEach((stream) => {
    const card = document.createElement("article");
    card.className = "result";
    const title = document.createElement("h2");
    title.textContent = stream.codec + " · " + stream.packets + " packets";
    const key = document.createElement("code");
    key.className = "key";
    key.textContent = stream.key;
    const status = document.createElement("p");
    status.className = "note";
    status.textContent = (stream.decode_status || "ok") + (stream.decode_message ? ": " + stream.decode_message : "");
    const list = document.createElement("dl");
    addStat(list, "Packets", String(stream.packets));
    addStat(list, "Lost packets", String(stream.lost_packets));
    const mitigation = stream.mitigation;
    if (mitigation && Array.isArray(mitigation.series)) {
      const techniques = [];
      if (mitigation.nack) techniques.push("NACK");
      if (mitigation.rtx) techniques.push("RTX");
      if (mitigation.red) techniques.push("RED");
      if (mitigation.ulpfec) techniques.push("ULPFEC");
      if (mitigation.flexfec) techniques.push(mitigation.flexfec_decoded ? "FlexFEC" : "FlexFEC (detected only)");
      if (mitigation.opus_inband_fec) techniques.push("Opus in-band FEC");
      addStat(list, "Loss mitigation", techniques.length ? techniques.join(", ") : "none");
      addStat(list, "Wire loss", String(mitigation.wire_lost));
      addStat(list, "NACKs sent", String(mitigation.nack_requests) + " sequences in " + String(mitigation.nack_packets) + " RTCP packets");
      addStat(list, "RTX received", String(mitigation.rtx_received));
      addStat(list, "Recovered by RTX", String(mitigation.recovered_rtx));
      addStat(list, "Recovered by RED", String(mitigation.recovered_red));
      addStat(list, "Recovered by FEC", String(mitigation.recovered_fec));
      addStat(list, "Recovered by LBRR", String(mitigation.recovered_lbrr || 0));
      if (mitigation.flexfec_repair_window) {
        addStat(list, "FlexFEC repair window", String(Math.round(Number(mitigation.flexfec_repair_window_s) * 1000)) + " ms");
      }
      addStat(list, "Late recoveries", String(mitigation.late_recoveries));
      addStat(list, "Residual loss", String(mitigation.residual_lost));
    }
    addStat(list, "Sequence errors", String(stream.sequence_errors));
    addStat(list, "Duplicates", String(stream.duplicates));
    addStat(list, "Out of order", String(stream.out_of_order));
    addStat(list, "Duration", formatNumber(stream.duration_seconds, 3) + " s");
    addStat(list, "Network jitter", formatNumber(stream.network_jitter_rtp_clock, 2) + " RTP clock (" + formatNumber(stream.network_jitter_ms, 3) + " ms)");
    addStat(list, "RFC 3550 jitter", formatNumber(stream.rfc3550_jitter_rtp_clock, 2) + " RTP clock (" + formatNumber(stream.rfc3550_jitter_ms, 3) + " ms)");
    addStat(list, "Drift", formatNumber(stream.drift_seconds, 6) + " s");
    addStat(list, "Average bitrate", formatNumber(stream.average_bitrate_kbps, 2) + " kbps");
    addStat(list, "Payload", String(stream.payload_bytes) + " bytes");
    const quality = stream.quality;
    if (quality && quality.available) {
      addStat(list, "R-factor", formatNumber(quality.r_factor, 2));
      addStat(list, "Estimated MOS", formatNumber(quality.mos, 2));
      addStat(list, "RTT used", formatNumber(quality.rtt_seconds, 6) + " s (" + quality.rtt_source + ")");
      addStat(list, "Loss used", formatNumber(quality.ppl_percent, 2) + "% (" + quality.loss_source + ")");
      addStat(list, "Jitter used", formatNumber(quality.jitter_ms, 3) + " ms (" + quality.jitter_source + ")");
      if (!quality.within_model) addStat(list, "E-model range", "outside the published loss or burst range");
    } else if (quality) {
      addStat(list, "Estimated MOS", "unavailable: " + (quality.reason || "not scored"));
    }
    const rtcp = stream.rtcp;
    if (rtcp) {
      addStat(list, "RTCP packets", String(rtcp.packets || 0));
      addStat(list, "Sender reports", String(rtcp.sender_reports || 0));
      addStat(list, "Receiver reports", String(rtcp.receiver_reports || 0));
      addStat(list, "PLI / FIR / NACK", String(rtcp.pli || 0) + " / " + String(rtcp.fir || 0) + " / " + String(rtcp.nack || 0));
      if (rtcp.have_rtt) {
        addStat(list, "RTT", formatNumber(rtcp.rtt_last_seconds, 6) + " s (" + String(rtcp.rtt_count || 0) + " samples)");
      }
      if (rtcp.have_receiver_report) {
        addStat(list, "Receiver fraction lost", formatNumber(rtcp.fraction_lost, 6));
        addStat(list, "Receiver cumulative lost", String(rtcp.cumulative_lost));
        addStat(list, "Receiver jitter", String(rtcp.reported_jitter) + " RTP clock (" + formatNumber(rtcp.reported_jitter_ms, 3) + " ms)");
      }
    }
    const dtmf = Array.isArray(stream.dtmf_events) ? stream.dtmf_events : [];
    if (dtmf.length) {
      const digits = dtmf.map((event) => {
        const ms = stream.clock_rate ? Math.round(Number(event.duration) * 1000 / stream.clock_rate) : event.duration;
        return event.digit + " (" + ms + " ms, volume " + event.volume + (event.end ? "" : ", open") + ")";
      });
      addStat(list, "DTMF", digits.join(", "));
    }
    let player = null;
    if (stream.decode_status === "ok" && stream.wav_base64) {
      player = document.createElement("audio");
      player.controls = true;
      player.preload = "metadata";
      const wavBytes = decodeBase64(stream.wav_base64);
      player.src = URL.createObjectURL(new Blob([wavBytes], { type: "audio/wav" }));
    } else if (stream.decode_message) {
      player = document.createElement("p");
      player.className = "note";
      player.textContent = stream.decode_message;
    }
    const downloads = document.createElement("div");
    downloads.className = "downloads";
    if (stream.wav_name && stream.wav_base64) {
      const wav = document.createElement("button");
      wav.type = "button";
      wav.textContent = "Download WAV";
      wav.addEventListener("click", () => {
        downloadBlob(stream.wav_name, new Blob([decodeBase64(stream.wav_base64)], { type: "audio/wav" }));
      });
      downloads.appendChild(wav);
    }
    const csv = document.createElement("button");
    csv.type = "button";
    csv.textContent = "Download CSV";
    csv.addEventListener("click", () => downloadBlob(stream.csv_name, new Blob([stream.csv], { type: "text/csv" })));
    downloads.appendChild(csv);
    if (stream.rtcp_csv) {
      const rtcpCsv = document.createElement("button");
      rtcpCsv.type = "button";
      rtcpCsv.textContent = "Download RTCP CSV";
      rtcpCsv.addEventListener("click", () => {
        downloadBlob("rtcp.csv", new Blob([stream.rtcp_csv], { type: "text/csv" }));
      });
      downloads.appendChild(rtcpCsv);
    }
    if (stream.mitigation_csv) {
      const mitigationCsv = document.createElement("button");
      mitigationCsv.type = "button";
      mitigationCsv.textContent = "Download mitigation CSV";
      mitigationCsv.addEventListener("click", () => {
        downloadBlob("mitigation.csv", new Blob([stream.mitigation_csv], { type: "text/csv" }));
      });
      downloads.appendChild(mitigationCsv);
    }
    if (stream.media_name) {
      const media = document.createElement("button");
      media.type = "button";
      media.textContent = "Download PCM";
      media.addEventListener("click", () => {
        downloadBlob(stream.media_name, new Blob([decodeBase64(stream.media_base64)], { type: "application/octet-stream" }));
      });
      downloads.appendChild(media);
    }
    const payload = document.createElement("button");
    payload.type = "button";
    payload.textContent = "Download raw RTP payload";
    payload.addEventListener("click", () => {
      downloadBlob(stream.payload_name, new Blob([decodeBase64(stream.payload_base64)], { type: "application/octet-stream" }));
    });
    downloads.appendChild(payload);
    card.append(title, key, status, list);
    if (mitigation && mitigation.notes && mitigation.notes.length) {
      const mitigationNote = document.createElement("p");
      mitigationNote.className = "note";
      mitigationNote.textContent = mitigation.notes.join(" ");
      card.appendChild(mitigationNote);
    }
    if (globalThis.RtpCharts) RtpCharts.mount(card, stream);
    if (player) card.appendChild(player);
    card.appendChild(downloads);
    resultsEl.appendChild(card);
  });
}

function processSelection() {
  if (!captureBytes) {
    setStatus("Open a capture first.");
    return;
  }
  const json = selectionJson();
  if (!JSON.parse(json).streams.length) {
    setStatus("Tick at least one stream.");
    return;
  }
  setStatus("Processing " + JSON.parse(json).streams.length + " streams…");
  const selection = new TextEncoder().encode(json);
  const dataPtr = mallocCopy(captureBytes);
  const selPtr = engine._malloc(selection.length + 1);
  const heap = engine.HEAPU8 || new Uint8Array(engine.wasmMemory.buffer);
  heap.set(selection, selPtr);
  heap[selPtr + selection.length] = 0;
  const outPtr = engine._rtp_process_json(dataPtr, captureBytes.length, selPtr);
  const text = engine.UTF8ToString(outPtr);
  engine._free(outPtr);
  engine._free(selPtr);
  engine._free(dataPtr);
  const result = JSON.parse(text);
  if (result.error) {
    resultsEl.replaceChildren();
    setStatus(result.error);
    return;
  }
  renderResults(result);
  setStatus("Processed " + result.streams.length + " streams.");
  resultsEl.scrollIntoView({block: "start"});
}

async function detectFile(file) {
  setStatus("Reading " + file.name + "…");
  const bytes = new Uint8Array(await file.arrayBuffer());
  await detectBytes(bytes);
}

document.querySelector("#file").addEventListener("change", (event) => {
  const input = event.target;
  const file = input.files && input.files[0];
  // Clear the control so choosing the same path again still fires change.
  input.value = "";
  if (!file) return;
  detectFile(file).catch((error) => setStatus(error.message));
});

document.querySelector("#sample").addEventListener("click", () => {
  setStatus("Loading the synthetic sample…");
  fetch("../tests/data/synthetic_call.json")
    .then((response) => {
      if (!response.ok) throw new Error("sample manifest was not found next to this page");
      return response.json();
    })
    .then((manifest) => fetch("../" + manifest.path))
    .then((response) => {
      if (!response.ok) throw new Error("sample capture was not found next to this page");
      return response.arrayBuffer();
    })
    .then((buffer) => detectBytes(new Uint8Array(buffer)))
    .catch((error) => setStatus(error.message));
});

processButton.addEventListener("click", () => {
  try {
    processSelection();
  } catch (error) {
    setStatus(error.message);
  }
});

exportButton.addEventListener("click", () => {
  const blob = new Blob([selectionJson()], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "selection.json";
  link.click();
  URL.revokeObjectURL(url);
});

createRtpDetect().then((ready) => {
  engine = ready;
  setStatus("Open a .pcap file.");
  if (new URLSearchParams(location.search).get("sample") === "1") {
    document.querySelector("#sample").click();
  }
}).catch((error) => setStatus("Could not load the detect engine: " + error.message));
