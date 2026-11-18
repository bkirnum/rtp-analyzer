#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#include "detect.hpp"
#include "stream_stats.hpp"

extern "C" {

// Returns a malloc'd JSON document. The caller frees it.
char* rtp_detect_json(const uint8_t* data, int size) {
  if (data == nullptr || size < 0) size = 0;
  const DetectResult result = detect_rtp_streams_buffer(data, static_cast<size_t>(size));
  const std::string json = candidates_to_json(result);
  char* out = static_cast<char*>(std::malloc(json.size() + 1));
  if (out == nullptr) return nullptr;
  std::memcpy(out, json.c_str(), json.size() + 1);
  return out;
}

// selection_json is the same document rtp_process --select reads.
// Returns a malloc'd JSON document. The caller frees it.
char* rtp_process_json(const uint8_t* data, int size, const char* selection_json) {
  if (data == nullptr || size < 0) size = 0;
  if (selection_json == nullptr) selection_json = "";
  MemoryProcessResult result;
  std::vector<StreamSelection> streams;
  if (!parse_selection_json(selection_json, streams, result.error)) {
    const std::string json = process_result_json(result);
    char* out = static_cast<char*>(std::malloc(json.size() + 1));
    if (out == nullptr) return nullptr;
    std::memcpy(out, json.c_str(), json.size() + 1);
    return out;
  }
  result = process_selected_streams_buffer(data, static_cast<size_t>(size), streams);
  const std::string json = process_result_json(result);
  char* out = static_cast<char*>(std::malloc(json.size() + 1));
  if (out == nullptr) return nullptr;
  std::memcpy(out, json.c_str(), json.size() + 1);
  return out;
}

}
