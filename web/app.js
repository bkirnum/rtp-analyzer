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

let engine = null;
let candidates = [];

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

async function detectBytes(bytes) {
  const ptr = engine._malloc(bytes.length);
  const heap = engine.HEAPU8 || new Uint8Array(engine.wasmMemory.buffer);
  heap.set(bytes, ptr);
  const outPtr = engine._rtp_detect_json(ptr, bytes.length);
  const text = engine.UTF8ToString(outPtr);
  engine._free(outPtr);
  engine._free(ptr);
  const result = JSON.parse(text);
  if (result.error) throw new Error(result.error);
  render(result);
  setStatus("Detected " + result.candidates.length + " rows.");
}

async function detectFile(file) {
  setStatus("Reading " + file.name + "…");
  const bytes = new Uint8Array(await file.arrayBuffer());
  await detectBytes(bytes);
}

document.querySelector("#file").addEventListener("change", (event) => {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  detectFile(file).catch((error) => setStatus(error.message));
});

document.querySelector("#sample").addEventListener("click", () => {
  setStatus("Loading the Linphone sample…");
  fetch("../tests/data/linphone_small.pcap")
    .then((response) => {
      if (!response.ok) throw new Error("sample capture was not found next to this page");
      return response.arrayBuffer();
    })
    .then((buffer) => detectBytes(new Uint8Array(buffer)))
    .catch((error) => setStatus(error.message));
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
