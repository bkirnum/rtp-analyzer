#pragma once

#include "timing.hpp"

#include <map>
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
  // A recovery later than this is counted as late. kDefaultPlayoutWindowS
  // approximates a playout buffer for audio and video. rtp_process --playout-ms
  // overrides it. FlexFEC uses the SDP repair-window instead when that fmtp is present.
  double playout_window_s = kDefaultPlayoutWindowS;
};

struct StreamProcessStatus {
  std::string key;
  std::string status;  // "ok", "unsupported", or "error"
  std::string message;
};

struct ProcessResult {
  std::string error;
  std::vector<std::string> processed_keys;
  std::vector<std::string> output_files;
  std::vector<StreamProcessStatus> stream_status;
};

// `text` is the selection document, not a filename:
//   {"streams":[{"key":"udp|10.0.0.1:4000|10.0.0.2:4002|0x01020304","codec":"PCMU/8000"}]}
// `codec` may be omitted when SDP already names the stream.
bool parse_selection_json(const std::string& text, std::vector<StreamSelection>& streams, std::string& error);

// `canonical` is the process map spelling, for example "PCMU/8000".
// `media_kind` is "audio" or "video".
bool lookup_process_codec(const std::string& requested, std::string& canonical, std::string& media_kind);

// `text` is "name/clock" or "name/clock/channels".
bool split_process_codec(const std::string& text, std::string& codec, int& channels, std::string& error);

// Options the native session stores for an override: sample_rate, and for
// opus also maxplaybackrate, channels, and stereo.
std::map<std::string, std::string> process_codec_options(const std::string& codec, int channels);

// Seconds per RTP timestamp tick used by the native CSV. G.711 and the other
// narrowband audio extractors use 10/80/1000. Opus, RED, and Speex use 1/clock.
// Video uses 1/90000. AMR-WB uses 10/160/1000.
double process_seconds_per_timestamp(const std::string& codec);

// Filename sample rate and channel count. Matches media_stream's constructor.
void process_stream_rate(const std::string& codec, const std::map<std::string, std::string>& options,
                         int& sample_rate, int& channels);

ProcessResult process_selected_streams(const ProcessRequest& request);
