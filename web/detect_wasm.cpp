#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#include "detect.hpp"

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

}
