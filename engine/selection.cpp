#include "process.hpp"

#include <cctype>

namespace {

std::string lower_copy(std::string text) {
  for (char& ch : text) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  return text;
}

const std::map<std::string, std::string> kCodecKind = {
    {"PCMA/8000", "audio"},
    {"PCMU/8000", "audio"},
    {"CN/8000", "audio"},
    {"G723/8000", "audio"},
    {"G721/8000", "audio"},
    {"G722/8000", "audio"},
    {"G729/8000", "audio"},
    {"G7221/16000", "audio"},
    {"G7221/32000", "audio"},
    {"GSM/8000", "audio"},
    {"GSM-FR/8000", "audio"},
    {"AMR/8000", "audio"},
    {"AMR-WB/16000", "audio"},
    {"G726-16/8000", "audio"},
    {"G726-24/8000", "audio"},
    {"G726-32/8000", "audio"},
    {"G726-40/8000", "audio"},
    {"AAL2-G726-16/8000", "audio"},
    {"AAL2-G726-24/8000", "audio"},
    {"AAL2-G726-32/8000", "audio"},
    {"AAL2-G726-40/8000", "audio"},
    {"EVRCNW/16000", "audio"},
    {"EVRCNW0/16000", "audio"},
    {"EVRCNW1/16000", "audio"},
    {"EVRCWB/16000", "audio"},
    {"EVRCWB0/16000", "audio"},
    {"EVRCWB1/16000", "audio"},
    {"EVRCB/8000", "audio"},
    {"EVRCB0/8000", "audio"},
    {"EVRCB1/8000", "audio"},
    {"opus/48000", "audio"},
    {"iLBC/8000", "audio"},
    {"EVS/16000", "audio"},
    {"telephone-event/8000", "audio"},
    {"telephone-event/16000", "audio"},
    {"telephone-event/48000", "audio"},
    {"MP4V-ES/90000", "video"},
    {"H261/90000", "video"},
    {"H263/90000", "video"},
    {"H263-1998/90000", "video"},
    {"H263-2000/90000", "video"},
    {"H264/90000", "video"},
    {"H265/90000", "video"},
    {"VP8/90000", "video"},
    {"VP9/90000", "video"},
    {"AV1/90000", "video"},
    {"red/8000", "audio"},
    {"red/16000", "audio"},
    {"red/32000", "audio"},
    {"red/48000", "audio"},
    {"SILK/16000", "audio"},
    {"speex/8000", "audio"},
    {"speex/16000", "audio"},
    {"speex/32000", "audio"},
};

void skip_ws(const std::string& text, size_t& i) {
  while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) i++;
}

bool parse_json_string(const std::string& text, size_t& i, std::string& value, std::string& error) {
  skip_ws(text, i);
  if (i >= text.size() || text[i] != '"') {
    error = "invalid selection json: expected a string";
    return false;
  }
  i++;
  value.clear();
  while (i < text.size()) {
    const char ch = text[i++];
    if (ch == '"') return true;
    if (ch == '\\') {
      if (i >= text.size()) break;
      const char esc = text[i++];
      if (esc == '"' || esc == '\\' || esc == '/') value.push_back(esc);
      else if (esc == 'n') value.push_back('\n');
      else if (esc == 't') value.push_back('\t');
      else if (esc == 'r') value.push_back('\r');
      else {
        error = "invalid selection json: unsupported string escape";
        return false;
      }
    } else {
      value.push_back(ch);
    }
  }
  error = "invalid selection json: unterminated string";
  return false;
}

bool expect_char(const std::string& text, size_t& i, char expected, std::string& error) {
  skip_ws(text, i);
  if (i >= text.size() || text[i] != expected) {
    error = std::string("invalid selection json: expected '") + expected + "'";
    return false;
  }
  i++;
  return true;
}

int clock_from_name(const std::string& codec) {
  const auto slash = codec.rfind('/');
  if (slash == std::string::npos || slash + 1 >= codec.size()) return 0;
  try {
    return std::stoi(codec.substr(slash + 1));
  } catch (...) {
    return 0;
  }
}

}  // namespace

bool lookup_process_codec(const std::string& requested, std::string& canonical, std::string& media_kind) {
  const std::string folded = lower_copy(requested);
  for (const auto& item : kCodecKind) {
    if (lower_copy(item.first) == folded) {
      canonical = item.first;
      media_kind = item.second;
      return true;
    }
  }
  return false;
}

bool split_process_codec(const std::string& text, std::string& codec, int& channels, std::string& error) {
  std::vector<std::string> parts;
  std::string current;
  for (char ch : text) {
    if (ch == '/') {
      parts.push_back(current);
      current.clear();
    } else {
      current.push_back(ch);
    }
  }
  parts.push_back(current);
  if (parts.size() < 2 || parts.size() > 3 || parts[0].empty() || parts[1].empty()) {
    error = "codec must be name/clock or name/clock/channels, not \"" + text + "\"";
    return false;
  }
  channels = 0;
  if (parts.size() == 3) {
    try {
      channels = std::stoi(parts[2]);
    } catch (...) {
      error = "invalid channel count in codec \"" + text + "\"";
      return false;
    }
    if (channels < 1) {
      error = "invalid channel count in codec \"" + text + "\"";
      return false;
    }
  }
  std::string kind;
  if (!lookup_process_codec(parts[0] + "/" + parts[1], codec, kind)) {
    error = "unknown codec \"" + parts[0] + "/" + parts[1] + "\"";
    return false;
  }
  return true;
}

std::map<std::string, std::string> process_codec_options(const std::string& codec, int channels) {
  std::map<std::string, std::string> options;
  const auto slash = codec.find('/');
  if (slash != std::string::npos && slash + 1 < codec.size()) {
    const std::string rate = codec.substr(slash + 1);
    options["sample_rate"] = rate;
    options["maxplaybackrate"] = rate;
  }
  if (channels > 0) {
    options["channels"] = std::to_string(channels);
    options["stereo"] = channels > 1 ? "1" : "0";
  }
  return options;
}

double process_seconds_per_timestamp(const std::string& codec) {
  if (codec.find("opus") != std::string::npos || codec.find("red") != std::string::npos ||
      codec.find("speex") != std::string::npos) {
    const int clock = clock_from_name(codec);
    if (clock > 0) return 1.0 / static_cast<double>(clock);
  }
  if (codec.find("AMR-WB") != std::string::npos) return 10.0 / 160.0 / 1000.0;
  std::string canonical;
  std::string kind;
  if (lookup_process_codec(codec, canonical, kind) && kind == "video") return 1.0 / 90000.0;
  return 10.0 / 80.0 / 1000.0;
}

void process_stream_rate(const std::string& codec, const std::map<std::string, std::string>& options,
                         int& sample_rate, int& channels) {
  sample_rate = 8000;
  channels = 1;
  try {
    if (codec.find("opus") != std::string::npos) {
      sample_rate = 48000;
      if (options.count("maxplaybackrate")) sample_rate = std::stoi(options.at("maxplaybackrate"));
      if (options.count("stereo")) channels = 1 + std::stoi(options.at("stereo"));
    } else {
      const auto slash = codec.rfind('/');
      if (slash != std::string::npos && slash + 1 < codec.size()) {
        sample_rate = std::stoi(codec.substr(slash + 1));
      }
      if (options.count("sample_rate")) sample_rate = std::stoi(options.at("sample_rate"));
      if (options.count("channels")) channels = std::stoi(options.at("channels"));
    }
  } catch (...) {
    sample_rate = 8000;
    channels = 1;
  }
}

bool parse_selection_json(const std::string& text, std::vector<StreamSelection>& streams, std::string& error) {
  streams.clear();
  size_t i = 0;
  if (!expect_char(text, i, '{', error)) return false;
  skip_ws(text, i);
  std::string field;
  if (!parse_json_string(text, i, field, error)) return false;
  if (field != "streams") {
    error = "invalid selection json: expected \"streams\"";
    return false;
  }
  if (!expect_char(text, i, ':', error)) return false;
  if (!expect_char(text, i, '[', error)) return false;
  skip_ws(text, i);
  if (i < text.size() && text[i] == ']') {
    i++;
  } else {
    while (i < text.size()) {
      if (!expect_char(text, i, '{', error)) return false;
      StreamSelection selection;
      bool saw_key = false;
      skip_ws(text, i);
      if (i >= text.size() || text[i] != '}') {
        while (i < text.size()) {
          std::string name;
          std::string value;
          if (!parse_json_string(text, i, name, error)) return false;
          if (!expect_char(text, i, ':', error)) return false;
          if (!parse_json_string(text, i, value, error)) return false;
          if (name == "key") {
            selection.key = value;
            saw_key = true;
          } else if (name == "codec") {
            selection.codec = value;
          } else {
            error = "invalid selection json: unknown field \"" + name + "\"";
            return false;
          }
          skip_ws(text, i);
          if (i < text.size() && text[i] == ',') {
            i++;
            continue;
          }
          break;
        }
      }
      if (!expect_char(text, i, '}', error)) return false;
      if (!saw_key || selection.key.empty()) {
        error = "invalid selection json: each stream needs a key";
        return false;
      }
      streams.push_back(selection);
      skip_ws(text, i);
      if (i < text.size() && text[i] == ',') {
        i++;
        continue;
      }
      break;
    }
    if (!expect_char(text, i, ']', error)) return false;
  }
  if (!expect_char(text, i, '}', error)) return false;
  skip_ws(text, i);
  if (i != text.size()) {
    error = "invalid selection json: trailing data";
    return false;
  }
  return true;
}
