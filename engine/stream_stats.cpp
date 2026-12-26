#include "stream_stats.hpp"

#include "Options.h"
#include "audio_decode.hpp"
#include "detect.hpp"
#include "ssrc_chain.hpp"
#include "rtpmap.hpp"
#include "Packet.h"
#include "audio_utils.h"
#include "g711_tables.hpp"
#include "opus_toc.hpp"
#include "pcap_file.hpp"
#include "static_payload.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <iomanip>
#include <map>
#include <memory>
#include <set>
#include <sstream>

extern Options global_options_;

namespace {

struct SeenStream {
  std::string dst_port;
  std::set<std::string> payload_types;
  std::map<std::string, std::string> sdp_codec_by_pt;
  std::map<std::string, std::string> encoding_parameters_by_pt;
};

struct Resolved {
  std::string codec;
  std::string media_kind;
  bool has_override = false;
  std::map<std::string, std::string> options;
  std::string encoding_parameters;
  double seconds_per_timestamp = 0;
  int sample_rate = 8000;
  int channels = 1;
};

struct LiveStream {
  std::string key;
  std::string src_ip;
  std::string dst_ip;
  std::string src_port;
  std::string dst_port;
  std::string ssrc;
  std::string canonical_ssrc;
  std::string payload_type;
  bool distinguish_ssrc = false;
  Resolved resolved;
  int session_id = 0;
  bool named = false;
  unsigned rtp_packet_count = 0;
  unsigned rtp_timestamp_prev = 0;
  uint16_t seq_num_prev = 0;
  double network_time_prev = 0;
  double network_time_normalized = 0;
  double rtp_time_normalized = 0;
  double network_time_delta = 0;
  double network_time_delta_normalized_sum = 0;
  double rtp_time_delta = 0;
  int rtp_timestamp_delta = 0;
  int seq_num_gap = 0;
  double jitter = 0;
  double drift = 0;
  double payload_size_sum = 0;
  unsigned samples_prev = 0;
  unsigned rtp_samples_last = 0;
  double rfc3550_jitter = 0;
  bool saw_delta = false;
  bool opus_toc_columns = false;
  tone_generator tone;
  bool tone_active = false;
  unsigned tone_timestamp = 0;
  unsigned tone_event = 0;
  unsigned tone_duration_prev = 0;
  std::string csv;
  std::vector<uint8_t> media;
  size_t media_pos = 0;
  std::vector<uint8_t> payload;
  std::vector<std::vector<uint8_t>> frames;
  StreamSummary summary;
};

struct LiveSession {
  int id = 0;
  std::string audio_port;
  std::string video_port;
  std::vector<LiveStream*> streams;
};

const char* kAudioHeader =
    "No., PCAP No., Capture Time, Timestamp, Sequence Number, SSRC, Payload Type, Marker, "
    "Network Time (s), RTP Time (s), Network Time Normalized (s), RTP Time Normalized (s), "
    "Network Time Delta (s),  Network Time Delta Normalized Sum (s), RTP Time Delta (s), "
    "Network Delay (s), Network Jitter (s), Network Drift (s), Payload Size, Timestamp Delta, "
    "Sequence Gap, Padding Flag, Average Bitrate (kbps), RFC2833 Event, RFC2833 End of Event, "
    "RFC2833 Duration, RFC2833 Event Volume, Comfort Noise Level, Abs Mean\n";

// Video frame columns come from the codec objects. This pass writes the shared
// statistics columns only, so the header stops where those columns stop.
const char* kSharedHeader =
    "No., PCAP No., Capture Time, Timestamp, Sequence Number, SSRC, Payload Type, Marker, "
    "Network Time (s), RTP Time (s), Network Time Normalized (s), RTP Time Normalized (s), "
    "Network Time Delta (s),  Network Time Delta Normalized Sum (s), RTP Time Delta (s), "
    "Network Delay (s), Network Jitter (s), Network Drift (s), Payload Size, Timestamp Delta, "
    "Sequence Gap, Padding Flag, Average Bitrate (kbps)\n";

bool supported_link(int link_type) {
  return link_type == 0 || link_type == 1 || link_type == 12 || link_type == 113;
}

const uint8_t* udp_payload(const std::shared_ptr<packet>& parsed, size_t& size) {
  size = 0;
  auto udp = parsed->user_datagram_protocol();
  if (!udp || !parsed->data()) return nullptr;
  const size_t start = udp->start() + udp->size();
  if (start > parsed->size()) return nullptr;
  size = parsed->size() - start;
  return parsed->data() + start;
}

bool is_stun(const uint8_t* payload, size_t size) {
  return size >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xa4 && payload[7] == 0x42;
}

bool is_dtls(const uint8_t* payload, size_t size) {
  if (size < 13) return false;
  if (payload[0] < 20 || payload[0] > 25) return false;
  return payload[1] == 0xfe && (payload[2] == 0xff || payload[2] == 0xfd || payload[2] == 0xfc);
}

int clock_rate_of(const std::string& codec) {
  return rtpmap_clock_rate(codec);
}

std::string json_escape(const std::string& text) {
  std::string out;
  out.push_back('"');
  for (unsigned char ch : text) {
    switch (ch) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (ch < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", ch);
          out += buf;
        } else {
          out.push_back(static_cast<char>(ch));
        }
    }
  }
  out.push_back('"');
  return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
  static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve((data.size() + 2) / 3 * 4);
  for (size_t i = 0; i < data.size(); i += 3) {
    const unsigned b0 = data[i];
    const unsigned b1 = i + 1 < data.size() ? data[i + 1] : 0;
    const unsigned b2 = i + 2 < data.size() ? data[i + 2] : 0;
    const unsigned triple = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(alphabet[(triple >> 18) & 63]);
    out.push_back(alphabet[(triple >> 12) & 63]);
    out.push_back(i + 1 < data.size() ? alphabet[(triple >> 6) & 63] : '=');
    out.push_back(i + 2 < data.size() ? alphabet[triple & 63] : '=');
  }
  return out;
}

std::string format_fixed(double value) {
  std::ostringstream out;
  out << std::fixed << std::setprecision(6) << value;
  return out.str();
}

void append_pcm(std::vector<uint8_t>& file, size_t& pos, const uint8_t* data, size_t size, size_t offset) {
  if (offset > pos) {
    file.insert(file.end(), offset - pos, 0);
    pos = offset;
  }
  file.insert(file.end(), data, data + size);
  pos += size;
}

bool g711_codec(const std::string& codec) {
  return codec == "PCMU/8000" || codec == "PCMA/8000";
}

std::string csv_row(LiveStream& stream, const std::shared_ptr<packet>& parsed, const std::string& capture_time,
                    double network_time) {
  auto rtp = parsed->realtime_transport_protocol();
  const double rtp_time = static_cast<double>(rtp->timestamp()) * stream.resolved.seconds_per_timestamp;
  std::ostringstream row;
  row << stream.rtp_packet_count << ", ";
  row << parsed->packet_no() << ",";
  row << capture_time << ",";
  row << rtp->timestamp() << ",";
  row << rtp->seq_num() << ",";
  row << rtp->ssrc() << ",";
  row << rtp->payload_type() << ",";
  row << (rtp->marker() ? 1 : 0) << ",";
  row << std::fixed << std::setprecision(6);
  row << network_time << ",";
  row << rtp_time << ",";
  row << stream.network_time_normalized << ",";
  row << stream.rtp_time_normalized << ",";
  row << stream.network_time_delta << ",";
  row << stream.network_time_delta_normalized_sum << ",";
  row << stream.rtp_time_delta << ",";
  row << 0.0f << ",";
  row << stream.jitter << ",";
  row << stream.drift << ",";
  row << std::dec << std::setw(3);
  row << rtp->payload_size() << ",";
  stream.payload_size_sum += static_cast<double>(rtp->payload_size());
  row << stream.rtp_timestamp_delta << ",";
  row << stream.seq_num_gap << ",";
  row << static_cast<int>(rtp->padding()) << ",";
  const double bitrate = stream.network_time_normalized > 0.001
                             ? (stream.payload_size_sum / stream.network_time_normalized * 8.0 / 1024.0)
                             : 0.0;
  row << bitrate << ",";
  return row.str();
}

void ensure_names(LiveStream& stream, const std::string& payload_type) {
  if (stream.named) return;
  std::ostringstream base;
  const int width = static_cast<int>(base.width());
  base << std::setfill('0') << std::setw(4) << stream.session_id;
  base.width(width);
  base << "_s_" << stream.src_ip << "_" << stream.src_port << "_d_" << stream.dst_ip << "_" << stream.dst_port;
  base << "_pt" << payload_type;
  if (stream.distinguish_ssrc) base << "_" << stream.ssrc;
  const std::string filename_base = base.str();
  const auto slash = stream.resolved.codec.find('/');
  const std::string label = slash == std::string::npos ? stream.resolved.codec : stream.resolved.codec.substr(0, slash);
  const std::string rate = std::to_string(static_cast<unsigned>(stream.resolved.sample_rate));
  const std::string channels = std::to_string(static_cast<unsigned>(stream.resolved.channels));
  stream.summary.csv_name = filename_base + "." + label + "-" + rate + "-" + channels + ".csv";
  stream.csv = stream.resolved.media_kind == "video" ? kSharedHeader : kAudioHeader;
  if (stream.opus_toc_columns) {
    const std::string marker = ", RFC2833 Event";
    const auto pos = stream.csv.find(marker);
    if (pos != std::string::npos) stream.csv.insert(pos, kOpusTocCsvHeader);
  }
  if (g711_codec(stream.resolved.codec)) {
    stream.summary.media_name = filename_base + "." + label + "-" + std::to_string(stream.resolved.sample_rate) + "-" +
                                std::to_string(stream.resolved.channels) + ".i16lin.pcm";
  }
  stream.summary.payload_name = filename_base + ".rtp-payload";
  stream.named = true;
}

bool same_endpoints(const LiveStream& stream, const std::shared_ptr<packet>& parsed) {
  auto ip = parsed->internet_protocol();
  auto udp = parsed->user_datagram_protocol();
  return stream.src_ip == ip->ip_address_src() && stream.dst_ip == ip->ip_address_dst() &&
         stream.src_port == udp->port_src() && stream.dst_port == udp->port_dst();
}

bool same_flow(const LiveStream& stream, const std::shared_ptr<packet>& parsed) {
  if (!same_endpoints(stream, parsed)) return false;
  auto rtp = parsed->realtime_transport_protocol();
  if (!rtp) return false;
  return stream.ssrc == rtp->ssrc();
}

bool same_handover(const LiveStream& stream, const std::shared_ptr<packet>& parsed,
                   const std::map<std::string, std::string>& chains) {
  if (!same_endpoints(stream, parsed)) return false;
  auto rtp = parsed->realtime_transport_protocol();
  auto udp = parsed->user_datagram_protocol();
  auto ip = parsed->internet_protocol();
  if (!rtp || !udp || !ip) return false;
  const std::string canonical = ssrc_chain_canonical(
      chains, ip->ip_address_src(), std::stoi(udp->port_src()),
      ip->ip_address_dst(), std::stoi(udp->port_dst()),
      rtp->payload_type(), rtp->ssrc());
  return !stream.canonical_ssrc.empty() && stream.canonical_ssrc == canonical;
}

bool session_matches(const LiveSession& session, const std::shared_ptr<packet>& parsed) {
  for (const LiveStream* stream : session.streams) {
    if (same_endpoints(*stream, parsed)) return true;
  }
  auto udp = parsed->user_datagram_protocol();
  const std::string src = udp->port_src();
  const std::string dst = udp->port_dst();
  if (!session.audio_port.empty() && (src == session.audio_port || dst == session.audio_port)) return true;
  if (!session.video_port.empty() && (src == session.video_port || dst == session.video_port)) return true;
  return false;
}

unsigned telephone_clock_rate(const std::string& codec) {
  const auto slash = codec.find('/');
  if (slash == std::string::npos) return 8000;
  const int rate = std::atoi(codec.c_str() + slash + 1);
  return rate > 0 ? static_cast<unsigned>(rate) : 8000;
}

void append_telephone_csv(LiveStream& stream, const telephone_event_fields& event) {
  char label[80];
  telephone_event_label(event.event, label, sizeof(label));
  std::ostringstream extra;
  extra << "\"" << label << "\"," << (event.end ? 1 : 0) << "," << event.duration << ","
        << static_cast<unsigned>(event.volume) << ",0,0";
  stream.csv += extra.str();
}

void note_dtmf_event(LiveStream& stream, const telephone_event_fields& event, bool new_event) {
  if (event.event > 15) return;
  if (new_event || stream.summary.dtmf_events.empty()) {
    DtmfEvent row;
    row.event = event.event;
    row.digit = dtmf_digit_name(event.event);
    row.volume = event.volume;
    row.duration = event.duration;
    row.end = event.end;
    stream.summary.dtmf_events.push_back(row);
    return;
  }
  DtmfEvent& row = stream.summary.dtmf_events.back();
  row.duration = event.duration;
  row.volume = event.volume;
  row.end = event.end || row.end;
}

void append_telephone_audio(LiveStream& stream, const std::shared_ptr<packet>& parsed, const std::string& packet_codec) {
  auto rtp = parsed->realtime_transport_protocol();
  telephone_event_fields event;
  if (!parse_telephone_event(rtp->payload(), rtp->payload_size(), event)) return;
  append_telephone_csv(stream, event);

  const unsigned timestamp = rtp->timestamp();
  // A retransmitted first packet still has the marker bit. Restart only on a
  // new timestamp or a new event code.
  const bool new_event = !stream.tone_active || timestamp != stream.tone_timestamp ||
                         event.event != stream.tone_event;
  note_dtmf_event(stream, event, new_event);
  if (new_event) {
    stream.tone_duration_prev = 0;
    stream.tone_active = true;
    stream.tone_timestamp = timestamp;
    stream.tone_event = event.event;
    double low = 0;
    double high = 0;
    if (dtmf_frequencies(event.event, low, high)) {
      stream.tone.initialize(low, high, event.volume, event.volume,
                             static_cast<size_t>(stream.resolved.sample_rate > 0 ? stream.resolved.sample_rate : 8000));
    }
  }

  unsigned delta = 0;
  if (event.duration > stream.tone_duration_prev) delta = event.duration - stream.tone_duration_prev;
  if (event.duration > stream.tone_duration_prev) stream.tone_duration_prev = event.duration;
  if (delta == 0 || event.event > 15 || stream.resolved.media_kind != "audio") {
    stream.rtp_samples_last = 0;
    stream.samples_prev = 0;
    return;
  }

  const unsigned event_clock = telephone_clock_rate(packet_codec);
  const int sample_rate = stream.resolved.sample_rate > 0 ? stream.resolved.sample_rate : 8000;
  const unsigned samples = static_cast<unsigned>((static_cast<uint64_t>(delta) * static_cast<unsigned>(sample_rate) + event_clock / 2) / event_clock);
  if (samples == 0) return;
  std::vector<int16_t> mono(samples);
  stream.tone.get(samples, mono.data());
  const int channels = stream.resolved.channels > 0 ? stream.resolved.channels : 1;
  std::vector<uint8_t> frame(static_cast<size_t>(samples) * static_cast<size_t>(channels) * 2u);
  int16_t* out = reinterpret_cast<int16_t*>(frame.data());
  if (channels == 1) {
    std::memcpy(out, mono.data(), frame.size());
  } else {
    for (unsigned i = 0; i < samples; ++i) {
      for (int ch = 0; ch < channels; ++ch) out[i * channels + ch] = mono[i];
    }
  }
  size_t offset = stream.media_pos;
  if (new_event && stream.rtp_time_normalized > 0) {
    offset = static_cast<size_t>(stream.rtp_time_normalized * sample_rate + 0.5) * static_cast<size_t>(channels) * 2u;
  }
  append_pcm(stream.media, stream.media_pos, frame.data(), frame.size(), offset);
  stream.rtp_samples_last = samples;
  stream.samples_prev = samples;
}

void accept_packet(LiveStream& stream, const std::shared_ptr<packet>& parsed, double network_time, double absolute_time,
                    bool include_in_decode, bool packet_is_opus, const std::string& packet_codec) {
  auto rtp = parsed->realtime_transport_protocol();
  const unsigned timestamp = rtp->timestamp();
  const uint16_t seq = rtp->seq_num();
  const bool have_previous = stream.rtp_timestamp_prev != 0 && stream.ssrc == rtp->ssrc();
  stream.rtp_packet_count++;
  if (have_previous) {
    stream.network_time_delta = network_time - stream.network_time_prev;
    stream.network_time_normalized += stream.network_time_delta;
    stream.rtp_timestamp_delta = uint32_delta(timestamp, stream.rtp_timestamp_prev);
    stream.rtp_time_delta = static_cast<double>(stream.rtp_timestamp_delta) * stream.resolved.seconds_per_timestamp;
    stream.rtp_time_normalized += stream.rtp_time_delta;
    stream.seq_num_gap = uint16_delta(seq, stream.seq_num_prev);
    const double expected = static_cast<double>(stream.samples_prev) * static_cast<double>(stream.seq_num_gap) *
                            stream.resolved.seconds_per_timestamp;
    stream.network_time_delta_normalized_sum += stream.network_time_delta - expected;
    stream.jitter = stream.network_time_delta - stream.rtp_time_delta;
    stream.drift = stream.network_time_normalized - stream.rtp_time_normalized;
    stream.saw_delta = true;
    if (stream.seq_num_gap == 0) stream.summary.duplicates++;
    if (stream.seq_num_gap < 0) stream.summary.out_of_order++;
    if (stream.seq_num_gap != 1) stream.summary.sequence_errors++;
    if (stream.seq_num_gap > 1) stream.summary.lost_packets += static_cast<uint64_t>(stream.seq_num_gap - 1);
    if (stream.resolved.seconds_per_timestamp > 0) {
      const double d = stream.network_time_delta / stream.resolved.seconds_per_timestamp -
                       static_cast<double>(stream.rtp_timestamp_delta);
      stream.rfc3550_jitter += (std::fabs(d) - stream.rfc3550_jitter) / 16.0;
    }
  }
  if (stream.ssrc != rtp->ssrc()) stream.ssrc = rtp->ssrc();

  ensure_names(stream, rtp->payload_type());
  const std::string capture_text = std::to_string(absolute_time);
  stream.csv += csv_row(stream, parsed, capture_text, network_time);
  if (stream.opus_toc_columns) {
    if (packet_is_opus) {
      stream.csv += opus_toc_csv_fields(rtp->payload(), rtp->payload_size());
    } else {
      stream.csv += kOpusTocCsvEmpty;
    }
  }
  const bool telephone = packet_codec.rfind("telephone-event/", 0) == 0;
  if (!telephone) stream.csv.push_back('\n');

  const uint8_t* payload = rtp->payload();
  const int payload_size = rtp->payload_size();
  if (payload && payload_size > 0) {
    stream.payload.insert(stream.payload.end(), payload, payload + payload_size);
    if (include_in_decode) stream.frames.emplace_back(payload, payload + payload_size);
    stream.summary.payload_bytes += static_cast<unsigned>(payload_size);
  } else if (include_in_decode) {
    stream.frames.emplace_back();
  }

  unsigned silence_bytes = 0;
  unsigned decoded_bytes = 0;
  std::vector<uint8_t> frame;
  if (include_in_decode && g711_codec(stream.resolved.codec) && payload && payload_size > 0) {
    if (stream.rtp_timestamp_delta > 0 && stream.rtp_timestamp_delta > static_cast<int>(stream.samples_prev) &&
        stream.samples_prev != 0 && stream.rtp_timestamp_delta > static_cast<int>(stream.rtp_samples_last)) {
      unsigned silence_samples = static_cast<unsigned>(stream.rtp_timestamp_delta) - stream.rtp_samples_last;
      if (silence_samples > 100000u) silence_samples = 100000u;
      silence_bytes = silence_samples * 2u;
    }
    decoded_bytes = static_cast<unsigned>(payload_size) * 2u;
    frame.assign(decoded_bytes + silence_bytes, 0);
    int16_t* linear = reinterpret_cast<int16_t*>(frame.data());
    const int16_t* table = stream.resolved.codec == "PCMU/8000" ? g711_ulaw_to_linear : g711_alaw_to_linear;
    for (int i = 0; i < payload_size; ++i) linear[i] = table[payload[i]];
    size_t offset = 0;
    if (stream.rtp_time_normalized > 0) {
      offset = static_cast<unsigned>(stream.rtp_time_normalized * stream.resolved.sample_rate + 0.5) * 2u;
    }
    append_pcm(stream.media, stream.media_pos, frame.data(), frame.size(), offset);
  }
  stream.rtp_samples_last = decoded_bytes >> 1;
  stream.samples_prev = (decoded_bytes + silence_bytes) >> 1;
  if (packet_is_opus && stream.opus_toc_columns) {
    const unsigned opus_samples = opus_packet_rtp_samples(payload, payload_size);
    if (opus_samples > 0) {
      stream.samples_prev = opus_samples;
      stream.rtp_samples_last = opus_samples;
    }
  }
  if (telephone) {
    append_telephone_audio(stream, parsed, packet_codec);
    stream.csv.push_back('\n');
  } else if (stream.tone_active) {
    stream.tone_active = false;
    stream.tone_duration_prev = 0;
  }

  stream.network_time_prev = network_time;
  stream.rtp_timestamp_prev = timestamp;
  stream.seq_num_prev = seq;
  stream.summary.packets = stream.rtp_packet_count;
  stream.summary.duration_seconds = stream.network_time_normalized;
  stream.summary.network_jitter_seconds = stream.jitter;
  stream.summary.network_jitter_ms = stream.jitter * 1000.0;
  stream.summary.network_jitter_rtp_clock =
      stream.resolved.seconds_per_timestamp > 0 ? stream.jitter / stream.resolved.seconds_per_timestamp : 0;
  stream.summary.rfc3550_jitter_rtp_clock = stream.rfc3550_jitter;
  stream.summary.rfc3550_jitter_ms = stream.rfc3550_jitter * stream.resolved.seconds_per_timestamp * 1000.0;
  stream.summary.drift_seconds = stream.drift;
  stream.summary.average_bitrate_kbps = stream.network_time_normalized > 0.001
                                            ? (stream.payload_size_sum / stream.network_time_normalized * 8.0 / 1024.0)
                                            : 0;
}

}  // namespace

bool resolve_packet_codec(const SeenStream& seen, const Resolved& item, const std::string& payload_type,
                          std::string& codec, std::string& kind) {
  const auto sdp = seen.sdp_codec_by_pt.find(payload_type);
  if (sdp != seen.sdp_codec_by_pt.end() && !sdp->second.empty() &&
      lookup_process_codec(sdp->second, codec, kind)) {
    return true;
  }
  std::string static_codec;
  if (lookup_static_payload_codec(payload_type, static_codec) &&
      lookup_process_codec(static_codec, codec, kind)) {
    return true;
  }
  if (item.has_override) {
    codec = item.codec;
    lookup_process_codec(codec, codec, kind);
    return true;
  }
  return false;
}

MemoryProcessResult process_selected_streams_buffer(const uint8_t* data, size_t size,
                                                   const std::vector<StreamSelection>& selection) {
  MemoryProcessResult result;
  global_options_.ignore_sip_sdp_ = false;
  global_options_.ignore_port_rules_ = false;
  if (selection.empty()) {
    result.error = "no streams selected";
    return result;
  }
  std::set<std::string> unique;
  for (const StreamSelection& item : selection) {
    if (!unique.insert(item.key).second) {
      result.error = "duplicate stream key: " + item.key;
      return result;
    }
  }

  std::map<std::string, SeenStream> seen;
  std::map<std::string, std::map<std::string, std::string>> sdp_by_port;
  std::map<std::string, std::map<std::string, std::string>> encoding_by_port;
  std::map<std::string, bool> encrypted_ports;
  std::vector<SsrcObservation> ssrc_observations;
  std::string read_error;
  const bool scanned = read_capture_buffer(data, size, [&](const CapturePacketView& view) {
    if (!read_error.empty()) return;
    if (!supported_link(view.link_type)) {
      read_error = "unsupported link-layer type " + std::to_string(view.link_type);
      return;
    }
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(view.data), view.size, 0, view.link_type);
    if (auto sip = parsed->session_initiation_protocol()) {
      if (sip->has_sdp()) {
        std::map<std::string, std::map<std::string, std::string>> codecs;
        std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> options;
        sip->codec_info(codecs, options);
        for (const auto& port : codecs) sdp_by_port[port.first] = port.second;
        for (const auto& port : sip->rtpmap_parameters()) encoding_by_port[port.first] = port.second;
        for (const auto& entry : sip->map_port_encrypted()) encrypted_ports[entry.first] = entry.second;
      }
    }
    auto rtp = parsed->realtime_transport_protocol();
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!rtp || !udp || !ip || rtp->version() != 2) return;
    size_t payload_size = 0;
    const uint8_t* payload = udp_payload(parsed, payload_size);
    if (payload && (is_stun(payload, payload_size) || is_dtls(payload, payload_size))) return;
    const std::string key = make_rtp_stream_key(ip->ip_address_src(), std::stoi(udp->port_src()),
                                                ip->ip_address_dst(), std::stoi(udp->port_dst()), rtp->ssrc());
    SeenStream& stream = seen[key];
    stream.dst_port = udp->port_dst();
    stream.payload_types.insert(rtp->payload_type());
    ssrc_observations.push_back(SsrcObservation{
        ip->ip_address_src(), std::stoi(udp->port_src()),
        ip->ip_address_dst(), std::stoi(udp->port_dst()),
        rtp->payload_type(), rtp->ssrc(), rtp->seq_num()});
  }, read_error);
  if (!scanned || !read_error.empty()) {
    result.error = read_error.empty() ? "cannot read capture" : read_error;
    return result;
  }
  for (auto& item : seen) {
    const auto sdp = sdp_by_port.find(item.second.dst_port);
    if (sdp != sdp_by_port.end()) item.second.sdp_codec_by_pt = sdp->second;
    const auto parameters = encoding_by_port.find(item.second.dst_port);
    if (parameters != encoding_by_port.end()) item.second.encoding_parameters_by_pt = parameters->second;
  }

  std::map<std::string, Resolved> resolved;
  for (const StreamSelection& item : selection) {
    const auto found = seen.find(item.key);
    if (found == seen.end()) {
      result.error = "unknown stream key: " + item.key;
      return result;
    }
    Resolved resolved_item;
    if (!item.codec.empty()) {
      int channels = 0;
      if (!split_process_codec(item.codec, resolved_item.codec, channels, result.error)) {
        result.error += " for " + item.key;
        return result;
      }
      RtpmapEncoding parsed;
      if (parse_rtpmap_encoding(item.codec, parsed)) resolved_item.encoding_parameters = parsed.parameters;
      std::string kind;
      lookup_process_codec(resolved_item.codec, resolved_item.codec, kind);
      resolved_item.media_kind = kind;
      resolved_item.has_override = true;
      resolved_item.options = process_codec_options(resolved_item.codec, channels);
    } else {
      std::string primary;
      std::string primary_kind;
      std::string primary_pt;
      bool any = false;
      for (const std::string& pt : found->second.payload_types) {
        std::string codec;
        std::string kind;
        if (!resolve_packet_codec(found->second, resolved_item, pt, codec, kind)) continue;
        any = true;
        if (primary.empty() || is_sidecar_codec(primary)) {
          primary = codec;
          primary_kind = kind;
          primary_pt = pt;
        }
      }
      if (!any || primary.empty()) {
        StreamSummary skipped;
        skipped.key = item.key;
        skipped.decode_status = "error";
        skipped.decode_message = "no codec for " + item.key + "; pass a codec override";
        result.streams.push_back(skipped);
        continue;
      }
      resolved_item.codec = primary;
      resolved_item.media_kind = primary_kind;
      const auto parameters = found->second.encoding_parameters_by_pt.find(primary_pt);
      if (parameters != found->second.encoding_parameters_by_pt.end()) {
        resolved_item.encoding_parameters = parameters->second;
      }
    }
    resolved_item.seconds_per_timestamp = process_seconds_per_timestamp(resolved_item.codec);
    process_stream_rate(resolved_item.codec, resolved_item.options, resolved_item.sample_rate, resolved_item.channels);
    resolved_item.media_kind = resolved_item.media_kind.empty() ? "audio" : resolved_item.media_kind;
    resolved[item.key] = resolved_item;
  }

  const std::map<std::string, std::string> ssrc_chains = ssrc_handover_chains(ssrc_observations);
  std::vector<LiveSession> sessions;
  std::vector<std::unique_ptr<LiveStream>> owned;
  int next_session = 0;
  bool have_start = false;
  double start_time = 0;
  size_t packet_no = 0;
  read_error.clear();
  const bool processed = read_capture_buffer(data, size, [&](const CapturePacketView& view) {
    if (!result.error.empty()) return;
    packet_no++;
    if (!have_start) {
      have_start = true;
      start_time = view.timestamp_seconds;
    }
    auto parsed = std::make_shared<packet>(const_cast<uint8_t*>(view.data), view.size, packet_no, view.link_type);
    auto rtp = parsed->realtime_transport_protocol();
    auto udp = parsed->user_datagram_protocol();
    auto ip = parsed->internet_protocol();
    if (!rtp || !udp || !ip || rtp->version() != 2) return;
    const std::string key = make_rtp_stream_key(ip->ip_address_src(), std::stoi(udp->port_src()),
                                                ip->ip_address_dst(), std::stoi(udp->port_dst()), rtp->ssrc());
    const auto item = resolved.find(key);
    if (item == resolved.end()) return;
    std::string codec;
    std::string kind;
    if (!resolve_packet_codec(seen[key], item->second, rtp->payload_type(), codec, kind)) return;
    const bool include_in_decode = !is_sidecar_codec(codec);
    LiveSession* session = nullptr;
    for (LiveSession& candidate : sessions) {
      if (session_matches(candidate, parsed)) {
        session = &candidate;
        break;
      }
    }
    if (!session) {
      sessions.push_back(LiveSession{});
      session = &sessions.back();
      session->id = next_session++;
      if (item->second.media_kind == "video") session->video_port = udp->port_dst();
      else session->audio_port = udp->port_dst();
    }
    LiveStream* stream = nullptr;
    for (LiveStream* candidate : session->streams) {
      if (same_flow(*candidate, parsed)) {
        stream = candidate;
        break;
      }
    }
    if (!stream) {
      for (LiveStream* candidate : session->streams) {
        if (same_handover(*candidate, parsed, ssrc_chains)) {
          stream = candidate;
          break;
        }
      }
    }
    if (!stream) {
      owned.push_back(std::make_unique<LiveStream>());
      stream = owned.back().get();
      stream->key = key;
      stream->src_ip = ip->ip_address_src();
      stream->dst_ip = ip->ip_address_dst();
      stream->src_port = udp->port_src();
      stream->dst_port = udp->port_dst();
      stream->ssrc = rtp->ssrc();
      stream->payload_type = rtp->payload_type();
      stream->canonical_ssrc = ssrc_chain_canonical(
          ssrc_chains, ip->ip_address_src(), std::stoi(udp->port_src()),
          ip->ip_address_dst(), std::stoi(udp->port_dst()),
          rtp->payload_type(), rtp->ssrc());
      for (LiveStream* existing : session->streams) {
        if (same_endpoints(*existing, parsed) && existing->payload_type == stream->payload_type) {
          stream->distinguish_ssrc = true;
          break;
        }
      }
      stream->resolved = item->second;
      stream->session_id = session->id;
      stream->summary.key = key;
      stream->summary.codec = item->second.codec;
      stream->summary.media_kind = stream->resolved.media_kind;
      stream->summary.encoding_parameters = item->second.encoding_parameters;
      stream->summary.clock_rate = clock_rate_of(rtpmap_with_parameters(item->second.codec, item->second.encoding_parameters));
      const auto encrypted = encrypted_ports.find(stream->dst_port);
      const bool payload_encrypted = encrypted != encrypted_ports.end() && encrypted->second;
      stream->opus_toc_columns = opus_toc_csv_enabled(stream->resolved.codec, payload_encrypted);
      if (stream->summary.clock_rate == 0) {
        stream->summary.clock_rate = stream->resolved.seconds_per_timestamp > 0
                                         ? static_cast<int>(std::lround(1.0 / stream->resolved.seconds_per_timestamp))
                                         : 0;
      }
      session->streams.push_back(stream);
    }
    accept_packet(*stream, parsed, view.timestamp_seconds - start_time, view.timestamp_seconds, include_in_decode,
                  codec.find("opus") != std::string::npos, codec);
  }, read_error);
  if (!result.error.empty()) return result;
  if (!processed || !read_error.empty()) {
    result.error = read_error.empty() ? "cannot read capture" : read_error;
    return result;
  }

  for (const StreamSelection& item : selection) {
    for (const auto& stream : owned) {
      if (stream->key == item.key || stream->summary.key == item.key) {
        stream->summary.csv = stream->csv;
        stream->summary.media = stream->media;
        stream->summary.payload = stream->payload;
        std::string stem = stream->summary.csv_name;
        const auto dot = stem.rfind('.');
        if (dot != std::string::npos) stem.erase(dot);
        const AudioWav wav = decode_stream_wav(stream->resolved.codec, stream->resolved.media_kind, stem, stream->frames,
                                               stream->media, stream->resolved.sample_rate, stream->resolved.channels);
        stream->summary.decode_status = wav.status;
        stream->summary.decode_message = wav.message;
        stream->summary.wav_name = wav.name;
        stream->summary.wav = wav.bytes;
        stream->summary.wav_sample_rate = wav.sample_rate;
        stream->summary.wav_channels = wav.channels;
        result.streams.push_back(stream->summary);
        break;
      }
    }
  }
  std::vector<std::string> keys;
  keys.reserve(selection.size());
  for (const StreamSelection& item : selection) keys.push_back(item.key);
  MitigationOptions mitigation_options;
  std::string mitigation_error;
  const std::vector<MitigationReport> reports =
      analyze_mitigation(data, size, keys, mitigation_options, mitigation_error);
  std::map<std::string, MitigationReport> by_key;
  for (const MitigationReport& report : reports) by_key[report.key] = report;
  for (StreamSummary& stream : result.streams) {
    const auto found = by_key.find(stream.key);
    if (found != by_key.end()) stream.mitigation = found->second;
  }
  return result;
}

std::string process_result_json(const MemoryProcessResult& result) {
  std::ostringstream out;
  out << std::setprecision(6) << std::fixed;
  out << "{\"error\":" << json_escape(result.error) << ",\"streams\":[";
  for (size_t i = 0; i < result.streams.size(); ++i) {
    const StreamSummary& stream = result.streams[i];
    if (i) out << ",";
    out << "{\"key\":" << json_escape(stream.key);
    out << ",\"codec\":" << json_escape(stream.codec);
    out << ",\"media_kind\":" << json_escape(stream.media_kind);
    out << ",\"packets\":" << stream.packets;
    out << ",\"lost_packets\":" << stream.lost_packets;
    out << ",\"sequence_errors\":" << stream.sequence_errors;
    out << ",\"duplicates\":" << stream.duplicates;
    out << ",\"out_of_order\":" << stream.out_of_order;
    out << ",\"duration_seconds\":" << format_fixed(stream.duration_seconds);
    out << ",\"network_jitter_seconds\":" << format_fixed(stream.network_jitter_seconds);
    out << ",\"network_jitter_rtp_clock\":" << format_fixed(stream.network_jitter_rtp_clock);
    out << ",\"network_jitter_ms\":" << format_fixed(stream.network_jitter_ms);
    out << ",\"rfc3550_jitter_rtp_clock\":" << format_fixed(stream.rfc3550_jitter_rtp_clock);
    out << ",\"rfc3550_jitter_ms\":" << format_fixed(stream.rfc3550_jitter_ms);
    out << ",\"drift_seconds\":" << format_fixed(stream.drift_seconds);
    out << ",\"average_bitrate_kbps\":" << format_fixed(stream.average_bitrate_kbps);
    out << ",\"payload_bytes\":" << stream.payload_bytes;
    out << ",\"clock_rate\":" << stream.clock_rate;
    out << ",\"encoding_parameters\":" << json_escape(stream.encoding_parameters);
    out << ",\"csv_name\":" << json_escape(stream.csv_name);
    out << ",\"csv\":" << json_escape(stream.csv);
    out << ",\"media_name\":" << json_escape(stream.media_name);
    out << ",\"media_base64\":" << json_escape(base64_encode(stream.media));
    out << ",\"payload_name\":" << json_escape(stream.payload_name);
    out << ",\"payload_base64\":" << json_escape(base64_encode(stream.payload));
    out << ",\"decode_status\":" << json_escape(stream.decode_status);
    out << ",\"decode_message\":" << json_escape(stream.decode_message);
    out << ",\"wav_name\":" << json_escape(stream.wav_name);
    out << ",\"wav_sample_rate\":" << stream.wav_sample_rate;
    out << ",\"wav_channels\":" << stream.wav_channels;
    out << ",\"wav_base64\":" << json_escape(base64_encode(stream.wav));
    out << ",\"mitigation\":" << mitigation_report_json(stream.mitigation);
    out << ",\"mitigation_csv\":" << json_escape(stream.mitigation.csv);
    out << ",\"dtmf_events\":[";
    for (size_t event_index = 0; event_index < stream.dtmf_events.size(); ++event_index) {
      const DtmfEvent& event = stream.dtmf_events[event_index];
      if (event_index) out << ",";
      out << "{\"event\":" << event.event;
      out << ",\"digit\":" << json_escape(event.digit);
      out << ",\"volume\":" << event.volume;
      out << ",\"duration\":" << event.duration;
      out << ",\"end\":" << (event.end ? "true" : "false");
      out << "}";
    }
    out << "]";
    out << "}";
  }
  out << "]}";
  return out.str();
}
