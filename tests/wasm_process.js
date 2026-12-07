// node tests/wasm_process.js web/rtp_detect.js tests/data/synthetic_call.pcap selection.json
const fs = require("fs");
const createRtpDetect = require(require("path").resolve(process.argv[2]));

createRtpDetect().then((engine) => {
  const bytes = fs.readFileSync(process.argv[3]);
  const selection = fs.readFileSync(process.argv[4]);
  const ptr = engine._malloc(bytes.length);
  const sel = engine._malloc(selection.length + 1);
  const heap = engine.HEAPU8 || new Uint8Array(engine.wasmMemory.buffer);
  heap.set(bytes, ptr);
  heap.set(selection, sel);
  heap[sel + selection.length] = 0;
  const outPtr = engine._rtp_process_json(ptr, bytes.length, sel);
  process.stdout.write(engine.UTF8ToString(outPtr));
  engine._free(outPtr);
  engine._free(sel);
  engine._free(ptr);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
