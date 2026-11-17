// node tests/wasm_detect.js web/rtp_detect.js tests/data/linphone_small.pcap
const fs = require("fs");
const createRtpDetect = require(require("path").resolve(process.argv[2]));

createRtpDetect().then((engine) => {
  const bytes = fs.readFileSync(process.argv[3]);
  const ptr = engine._malloc(bytes.length);
  const heap = engine.HEAPU8 || new Uint8Array(engine.wasmMemory.buffer);
  heap.set(bytes, ptr);
  const outPtr = engine._rtp_detect_json(ptr, bytes.length);
  process.stdout.write(engine.UTF8ToString(outPtr));
  engine._free(outPtr);
  engine._free(ptr);
}).catch((error) => {
  console.error(error);
  process.exit(1);
});
