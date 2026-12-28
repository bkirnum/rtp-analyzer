#pragma once

#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "audio_utils.h"
#include "Container.h"
#include "JitterBuffer.h"
#include "MediaExtractors.h"
#include "Options.h"
#include "Packet.h"
#include "ssrc_chain.hpp"

////////////////////////////////////////////////////////////////////////////////////////////////
struct global_map_payload_type_codec
{
public:
  static const std::string& at(const std::string& payload_type) {
    return map_.at(payload_type);
  };
  static void insert(const std::pair<std::string, std::string> pair) { map_.insert(pair); };
  static void insert(const std::map<std::string, std::string>::const_iterator begin, const std::map<std::string, std::string>::const_iterator end) { map_.insert(begin, end);
  };
// const std::string& operator[](const std::string& payload_type) { return map_[payload_type]; };
  static const std::map<std::string, std::string>::const_iterator begin() { return map_.begin(); };
  static const std::map<std::string, std::string>::const_iterator end() { return map_.end(); };
  static size_t count(const std::string& payload_type) {
    return map_.count(payload_type);
  };
private:
  static std::map<std::string, std::string> map_;
};
////////////////////////////////////////////////////////////////////////////////////////////////

////////////////////////////////////////////////////////////////////////////////////////////////
extern std::map<std::string, std::map<std::string, std::string>> global_map_port_payload_type_codec_;
// Speech codec observed on one RTP stream. A telephone-event-only stream is absent.
extern std::map<std::string, std::string> global_stream_speech_codec_;
extern std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> global_map_port_payload_type_options_;
extern Options global_options_;

//IP addresses and UDP ports to filter out.
extern std::map<std::string, std::string> global_map_ip_address_filter_src_;
struct global_map_ip_address_filter_src {
public:
  static const std::string& at(const std::string& ip_address) {
    return map_.at(ip_address); };
  static void insert(const std::pair<std::string, std::string> pair) {
    map_.insert(pair);
  };
  static size_t count(const std::string& ip_address) {
    return map_.count(ip_address);
  };
private:
  static std::map<std::string, std::string> map_;
};
extern std::map<std::string, std::string> global_map_ip_address_filter_dst_;
extern std::map<std::string, std::string> global_map_udp_port_filter_src_;
extern std::map<std::string, std::string> global_map_udp_port_filter_dst_;
////////////////////////////////////////////////////////////////////////////////////////////////

struct global_map_codec_media_type {
public:
  static const std::string& at(const std::string& codec) {
    return map_.at(codec);
  };
  static const std::map<std::string, std::string>::const_iterator begin() {
    return map_.begin();
  };
  static const std::map<std::string, std::string>::const_iterator end() {
    return map_.end();
  };
private:
  static const std::map<std::string, std::string> map_;
};

///////////////////////////////////////////////////////////////////////
//TBD - Derive audio and video media stream objects.
///////////////////////////////////////////////////////////////////////
class media_stream
{
public:
  media_stream(
     std::shared_ptr<class packet> packet
   , std::map<std::string, std::map<std::string, std::string>>& map_port_payload_type_codec
   , std::map<std::string, std::map<std::string, std::map<std::string, std::string>>>& map_payload_type_options
   , unsigned session_id
   , const std::string& media_type
   , bool is_encrypted
   , const std::filesystem::path& output_path
   );
  virtual ~media_stream();

  void       Process(std::shared_ptr<packet> packet, double network_time, std::string& capture_time);
  void       ProcessAudio(std::shared_ptr<packet> packet);
  void       ProcessVideo(std::shared_ptr<packet> packet);
  // SDP encryption is known after the stream object is constructed. The CSV
  // header is written on the first packet, so the flag has to be updated first.
  void       set_encrypted(bool encrypted) { is_encrypted_ = encrypted; }
  // A second SSRC on the same port and payload type needs the SSRC in the
  // file name. The first stream on that port keeps the historical name.
  void       set_distinguish_ssrc(bool distinguish) { distinguish_ssrc_ = distinguish; }

  std::string     GetStatisticsHeader();
  std::string     GetStatistics(std::shared_ptr<packet> packet);

  std::string     ip_address_src() {return ip_address_src_;};
  std::string     ip_address_dst() {return ip_address_dst_;};
  std::string    ip_address_src_;
private:
  std::string    ip_address_dst_;

public:
  std::string     port_src() {return port_src_;};
  std::string     port_dst() {return port_dst_;};
private:
  std::string    port_src_;
  std::string    port_dst_;

//Port Sharing
public:
  std::string     ssrc() {
    return ssrc_;
  };
  std::string     payload_type() {
    return payload_type_;
  };
  void            set_canonical_ssrc(const std::string& canonical) { canonical_ssrc_ = canonical; }
  std::string     canonical_ssrc() const {
    return canonical_ssrc_.empty() ? ssrc_ : canonical_ssrc_;
  }
  SsrcObservation ssrc_observation() const {
    return SsrcObservation{
        ip_address_src_, std::stoi(port_src_),
        ip_address_dst_, std::stoi(port_dst_),
        payload_type_, ssrc_, 0};
  }
private:
  std::string    ssrc_;

  std::string    payload_type_;

  std::string    filename_base_;
  std::string    filename_media_;
  std::string    filename_csv_;
  bool           distinguish_ssrc_ = false;
  std::string    canonical_ssrc_;
  std::ofstream  file_csv_;

// Logs uint8_ arrays for each packet with some Wireshark like comments
  std::string    filename_bytes_;
  std::ofstream  file_bytes_;

public:
  bool belongs_to(std::shared_ptr<packet> packet);
  std::string GetInfo();

  unsigned     session_id() {
    return session_id_;
  };
private:
  unsigned     session_id_;

// Statistics
  unsigned   rtp_packet_count_;
  unsigned   rtp_timestamp_prev_;
  int            rtp_timestamp_delta_;
  double         rtp_time_delta_;
  double         time_delta_expected_;
  double         rtp_time_normalized_;
  double         rtp_time_curr_;
  double         rtp_time_prev_;
  double         network_time_curr_;
  double         network_time_;
  double         network_time_prev_;
  double         network_time_normalized_;
  double         network_time_delta_;
  double         network_time_delta_normalized_sum_;
  unsigned   lost_packets_total_;
  double         jitter_;
  double         drift_;
  bool           marker_prev_;
  bool           marker_prev_dejittered_;
  uint8_t  payload_type_prev_;
  uint16_t seq_num_prev_;
  int            seq_num_gap_;
  unsigned   samples_prev_;
  unsigned   samples_prev_dejittered_;
  std::string         capture_time_;
  double         payload_size_sum_ = 0;
  double         frame_rate_sum_network_ = 0;
  double         frame_rate_sum_rtp_ = 0;

  std::string         media_type_;
protected:
  class media_extractor_audio* media_extractor_audio_;
  class media_extractor_video* media_extractor_video_;
public:
  double         GetRTPSecPerSample();

protected:
  container_audio* container_audio_;
  container_video* container_video_;

//////////////////////////////////////////////////////////
// Audio
//////////////////////////////////////////////////////////
private:
  struct{
    uint8_t   event;
    bool      end;
    unsigned  level;
    unsigned  duration;
   } rfc2833_;
  telephone_event_tracker rfc2833_tracker_;

protected:
  tone_generator tone_generator_;

private:
  struct{
    unsigned Level;
  } ComfortNoisePayload;

  int sample_rate_;
  int channels_;
  std::string speech_codec_;
  void adopt_speech_output_clock();
protected:
  std::vector<uint8_t> temp_buffer_;

//////////////////////////////////////////////////////////
// Video
//////////////////////////////////////////////////////////
private:
  unsigned   video_frame_id_ = 0;
  unsigned   key_count_ = 0;
  unsigned   pli_count_ = 0;
  unsigned   fir_count_ = 0;
  unsigned   idr_count_ = 0;
  unsigned   nack_count_ = 0;
  unsigned   packets_per_frame_ = 0;
  unsigned   packets_per_idr_frame_ = 0;
  double         video_frame_rate_network_ = 0;
  double         video_frame_rate_rtp_ = 0;
  double         key_frame_time_delta_ = 0;
  double         key_frame_time_prev_ = 0;
  bool           check_new_frame_sequence_for_key_frame_ = true;

  std::string         rtcp_feedback_;

public:
  void           set_rtcp_feedback(const std::string& feedback);

private:
  std::map<std::string, std::map<std::string, std::string>>& map_port_payload_type_codec_;  // ["port"]["payload type"] = "codec"
  std::map<std::string, std::map<std::string, std::map<std::string, std::string>>>& map_media_type_payload_type_options_;

  JitterBuffer jitter_buffer_;

  bool enable_media_generation_ = true;  //In case media is encrypted, etc.
  bool is_encrypted_ = false;
  bool opus_toc_columns_ = false;
#if 0
protected:
  std::vector<uint8_t> media_buffer_;
#else
private:
  uint8_t media_buffer_[100000];
  size_t data_size_ = 0;
#endif

  const std::filesystem::path output_path_;
};

/////////////////////////////////////////////////////////////////////

class session {
public:
  session(std::shared_ptr<packet> packet, const std::filesystem::path& output_path);
  session(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options, const std::filesystem::path& output_path);
  virtual ~session();

  void        insert(std::shared_ptr<packet> packet, double network_time, std::string& capture_time);
  void        insert(std::shared_ptr<packet> packet, double network_time, std::string& capture_time, std::string& codec, std::map<std::string, std::string>& options, bool& new_stream_added);
  bool        belongs_to(std::shared_ptr<packet> packet);
  void        insert_feedback(std::shared_ptr<packet> packet);

private:
  int        streams_reported_;
public:
  std::string      GetInfo();

private:
  std::string     from_;
  std::string     to_;
  std::string     call_id_;
  std::string     port_dst_audio_rtp_;
  std::string     port_dst_video_rtp_;
  std::string     port_dst_audio_rtcp_;
  std::string     port_dst_video_rtcp_;
  bool       port_dst_audio_rtcp_mux_;
  bool       port_dst_video_rtcp_mux_;

  std::string     ip_address_src_;
  std::string     ip_address_dst_;

  double     network_time_;

  media_stream* find_media_stream(std::shared_ptr<packet> packet);
  std::vector<media_stream*> media_streams_;
//std::vector<std::shared_ptr<media_stream>> media_streams_;
public:
  int            media_streams_size() {
    return (int)media_streams_.size();
  }

  bool         has_sdp_info() { return has_sdp_info_; };
private:
  bool        has_sdp_info_;

  static unsigned count_;

public:
  unsigned id() {
    return id_;
  }
private:
  unsigned id_;

public:
  std::map<std::string, std::map<std::string, std::string>>& map_port_payload_type_codec() {
    return map_port_payload_type_codec_;
  }
private:
  std::map<std::string, std::map<std::string, std::string>> map_port_payload_type_codec_;
  std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> map_media_type_payload_type_options_;

public:
  std::map<std::string, std::string>& map_port_protocol() {
    return map_port_protocol_;
  }
private:
  std::map<std::string, std::string> map_port_protocol_;

public:
  void set_port_media_type(const std::string& port, const std::string& media_type) {
    map_port_media_type_[port] = media_type;
  }
  std::string get_port(const std::string& media_type) {
    for (auto& it : map_port_media_type_) if (it.second == media_type) return it.first; return {};
  }

  std::string get_media_type(const std::string& port) {
    if (map_port_media_type_.count(port))
      return map_port_media_type_[port]; return {};
  }
private:
  std::map<std::string, std::string> map_port_media_type_;

public:
  bool port_encrypted(const std::string& port) {
    return (map_port_encrypted_.count(port) ? map_port_encrypted_[port] : false);
  }
  // Copy SDP RTP/SAVP results onto this session and onto streams already created.
  void apply_port_encryption(const std::map<std::string, bool>& ports);
  void set_ssrc_chains(const std::map<std::string, std::string>* chains);
private:
  std::map<std::string, bool> map_port_encrypted_;
  const std::map<std::string, std::string>* ssrc_chains_ = nullptr;

  std::ofstream file_sdp_;
  const std::filesystem::path output_path_;
};

/////////////////////////////////////////////////////////////////////

class audio_compositor {
public:
  audio_compositor(std::string& a_strFilename, int a_iNumChannels);
  virtual ~audio_compositor();

private:
  container_audio* container_;
};

/////////////////////////////////////////////////////////////////////

class session_manager {
public:
  session_manager();
  virtual ~session_manager();

  session* find_session(std::shared_ptr<packet> packet);
  session* new_session(std::shared_ptr<packet> packet);
  session* new_session(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  void reset();

  std::vector<std::string> GetInfo();

protected:
  std::list<session*> sessions_;

  class audio_compositor* audio_compositor_;

public:
  void set_path(std::filesystem::path& path) {
    output_path_ = path;
  };
  void set_ssrc_chains(const std::map<std::string, std::string>& chains) {
    ssrc_chains_ = chains;
  }
private:
  std::filesystem::path output_path_;
  std::map<std::string, std::string> ssrc_chains_;
};
