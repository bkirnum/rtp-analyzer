#pragma once

#include <string>
#include <vector>

// Process only the RTP streams the caller selected. This does not prompt for
// a codec. A stream is processed when its detect key is listed and a codec is
// known, either from SIP SDP or from `codec`. `codec` is an encoding name and
// clock rate, with an optional channel count: "PCMU/8000" or "opus/48000/2".
// An override replaces the SDP codec for every payload type on that stream.

struct StreamSelection {
  std::string key;
  std::string codec;
};

struct ProcessRequest {
  std::string capture_path;
  std::string output_directory;
  std::vector<StreamSelection> streams;
};

struct ProcessResult {
  std::string error;
  std::vector<std::string> processed_keys;
  std::vector<std::string> output_files;
};

// `text` is the selection document, not a filename:
//   {"streams":[{"key":"udp|10.0.0.1:4000|10.0.0.2:4002|0x01020304","codec":"PCMU/8000"}]}
// `codec` may be omitted when SDP already names the stream.
bool parse_selection_json(const std::string& text, std::vector<StreamSelection>& streams, std::string& error);

ProcessResult process_selected_streams(const ProcessRequest& request);
