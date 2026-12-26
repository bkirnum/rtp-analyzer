#include <arpa/inet.h>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>

#include "ContainerIVF.h"
#include "ContainerWAV.h"
#include "SessionObj.h"
#include "ssrc_chain.hpp"
#include "opus_toc.hpp"
#include "rtpmap.hpp"
#include "static_payload.hpp"

std::map<std::string, std::string> global_map_payload_type_codec::map_;

const std::map<std::string, std::string> global_map_codec_media_type::map_ = {
     { "PCMA/8000", "audio" }
   , { "PCMU/8000", "audio" }
   , { "CN/8000", "audio" }
   , { "G723/8000", "audio" }
   , { "G721/8000", "audio" }
   , { "G722/8000", "audio" }
   , { "G729/8000", "audio" }
   , { "G7221/16000", "audio" }
   , { "G7221/32000", "audio" }
   , { "GSM/8000", "audio" }
   , { "GSM-FR/8000", "audio" }
   , { "AMR/8000", "audio" }
   , { "AMR-WB/16000", "audio" }
   , { "G726-16/8000", "audio" }
   , { "G726-24/8000", "audio" }
   , { "G726-32/8000", "audio" }
   , { "G726-40/8000", "audio" }
   , { "AAL2-G726-16/8000", "audio" }
   , { "AAL2-G726-24/8000", "audio" }
   , { "AAL2-G726-32/8000", "audio" }
   , { "AAL2-G726-40/8000", "audio" }
   , { "EVRCNW/16000", "audio" }
   , { "EVRCNW0/16000", "audio" }
   , { "EVRCNW1/16000", "audio" }
   , { "EVRCWB/16000", "audio" }
   , { "EVRCWB0/16000", "audio" }
   , { "EVRCWB1/16000", "audio" }
   , { "EVRCB/8000", "audio" }
   , { "EVRCB0/8000", "audio" }
   , { "EVRCB1/8000", "audio" }
   , { "opus/48000", "audio" }
   , { "iLBC/8000", "audio" }
   , { "EVS/16000", "audio" }
   , { "telephone-event/8000", "audio" }
   , { "telephone-event/16000", "audio" }
   , { "telephone-event/48000", "audio" }
   , { "MP4V-ES/90000", "video" }
   , { "H261/90000", "video" }
   , { "H263/90000", "video" }
   , { "H263-1998/90000", "video" }
   , { "H263-2000/90000", "video" }
   , { "H264/90000", "video" }
   , { "H265/90000", "video" }
   , { "VP8/90000", "video" }
   , { "VP9/90000", "video" }
   , { "AV1/90000", "video" }
   , { "red/8000", "audio" }
   , { "red/16000", "audio" }
   , { "red/32000", "audio" }
   , { "red/48000", "audio" }
   , { "SILK/16000", "audio" }
   , { "speex/8000", "audio" }
   , { "speex/16000", "audio" }
   , { "speex/32000", "audio" }
};

//const char* const global_map_codec_media_type::codecs_[] = generate([](auto&&){ return new ; }, global_map_codec_media_type::map_.size()).make_container();

// Built from SDP or manual codec selection.
std::map<std::string, std::map<std::string, std::string>> global_map_port_payload_type_codec_; // ["port"]["payload type"] = "codec"

std::map<std::string, std::map<std::string, std::map<std::string, std::string>>> global_map_port_payload_type_options_; // ["port"]["payload type"] = options

//IP addresses and UDP ports to filter out.
std::map<std::string, std::string> global_map_ip_address_filter_src_;
std::map<std::string, std::string> global_map_ip_address_filter_dst_;
static const std::map<std::string, std::string> global_map_udp_port_filter_base_ = {
    {"5355", "LLMNR"}
  , {"5353", "MDNS"}
};
std::map<std::string, std::string> global_map_udp_port_filter_src_ = global_map_udp_port_filter_base_;
std::map<std::string, std::string> global_map_udp_port_filter_dst_ = global_map_udp_port_filter_base_;

Options global_options_;

#define RFC3833_EVENT(p)    (*(uint8_t*)(p))
#define RFC3833_EBIT(p)     ((*(uint8_t*)((p)+1)&0x80)?1:0)
#define RFC3833_VOLUME(p)   (*(uint8_t*)((p)+1)&0x3f)
#define RFC3833_DURATION(p) ntohs(*(uint16_t*)((p)+2))

const std::map<std::string, std::pair<double, double>> dtmf_frequency_map = {
     { "0", { 941, 1336 }}
   , { "1", { 697, 1209 }}
   , { "2", { 697, 1336 }}
   , { "3", { 697, 1477 }}
   , { "4", { 770, 1209 }}
   , { "5", { 770, 1336 }}
   , { "6", { 770, 1477 }}
   , { "7", { 852, 1209 }}
   , { "8", { 852, 1336 }}
   , { "9", { 852, 1477 }}
   , { "*", { 941, 1209 }}
   , { "#", { 941, 1477 }}
   , { "A", { 697, 1633 }}
   , { "B", { 770, 1633 }}
   , { "C", { 852, 1633 }}
   , { "D", { 941, 1633 }}
};

const std::map<unsigned, std::string> dtmf_event_name_map = {
     {  0, "0" }
   , {  1, "1" }
   , {  2, "2" }
   , {  3, "3" }
   , {  4, "4" }
   , {  5, "5" }
   , {  6, "6" }
   , {  7, "7" }
   , {  8, "8" }
   , {  9, "9" }
   , { 10, "*" }
   , { 11, "#" }
   , { 12, "A" }
   , { 13, "B" }
   , { 14, "C" }
   , { 15, "D" }
};

const std::map<unsigned, std::string> rfc2833_event_info = {
     {   0, " DTMF 0" }
   , {   1, " DTMF 1" }
   , {   2, " DTMF 2" }
   , {   3, " DTMF 3" }
   , {   4, " DTMF 4" }
   , {   5, " DTMF 5" }
   , {   6, " DTMF 6" }
   , {   7, " DTMF 7" }
   , {   8, " DTMF 8" }
   , {   9, " DTMF 9" }
   , {  10, " DTMF *" }
   , {  11, " DTMF #" }
   , {  12, " DTMF A" }
   , {  13, " DTMF B" }
   , {  14, " DTMF C" }
   , {  15, " DTMF D" }
   , {  32, "Fax ANS            " }
   , {  33, "Fax /ANS           " }
   , {  34, "Fax ANSam          " }
   , {  35, "Fax /ANSam         " }
   , {  36, "Fax CNG            " }
   , {  37, "Fax V.21 ch 1 0 bit" }
   , {  38, "Fax V.21 ch 1 1 bit" }
   , {  39, "Fax V.21 ch 2 0 bit" }
   , {  40, "Fax V.21 ch 2 1 bit" }
   , {  41, "Fax CRdi           " }
   , {  42, "Fax CRdr           " }
   , {  43, "Fax CRe            " }
   , {  44, "Fax ESi            " }
   , {  45, "Fax ESr            " }
   , {  46, "Fax MRdi           " }
   , {  47, "Fax MRdr           " }
   , {  48, "Fax MRe            " }
   , {  49, "Fax CT             " }
   , {  64, "Off Hook             " }
   , {  65, "On Hook              " }
   , {  66, "Dial Tone            " }
   , {  67, "PABX int dial tone   " }
   , {  68, "Special dial tone    " }
   , {  69, "Second dial tone     " }
   , {  70, "Ringing tone         " }
   , {  71, "Special ring tone    " }
   , {  72, "Busy tone            " }
   , {  73, "Congestion tone      " }
   , {  74, "Special info tone    " }
   , {  75, "Comfort tone         " }
   , {  76, "Hold tone            " }
   , {  77, "Record tone          " }
   , {  78, "Caller waiting tone  " }
   , {  79, "Call waiting tone    " }
   , {  80, "Pay tone             " }
   , {  81, "Pos indication tone  " }
   , {  82, "Neg indication tone  " }
   , {  83, "Warning tone         " }
   , {  84, "Intrusion tone       " }
   , {  85, "Calling card svc tone" }
   , {  86, "Payphone recog tone  " }
   , {  87, "CPE alerting signal  " }
   , {  88, "Off hook warning tone" }
   , {  89, "Ring                 " }
   , {  96, "Acceptance tone             " }
   , {  97, "Confirmation tone           " }
   , {  98, "Dial tone, recall           " }
   , {  99, "End of 3 party service tone " }
   , { 100, "Facilities tone             " }
   , { 101, "Line lockout tone           " }
   , { 102, "Number unobtainable tone    " }
   , { 103, "Offering tone               " }
   , { 104, "Permanent signal tone       " }
   , { 105, "Preemption tone             " }
   , { 106, "Queue tone                  " }
   , { 107, "Refusal tone                " }
   , { 108, "Route tone                  " }
   , { 109, "Valid tone                  " }
   , { 110, "Waiting tone                " }
   , { 111, "Warning tone (end of period)" }
   , { 112, "Warning tone (PIP tone)     " }
   , { 128, "MF 0                        " }
   , { 129, "MF 1                        " }
   , { 130, "MF 2                        " }
   , { 131, "MF 3                        " }
   , { 132, "MF 4                        " }
   , { 133, "MF 5                        " }
   , { 134, "MF 6                        " }
   , { 135, "MF 7                        " }
   , { 136, "MF 8                        " }
   , { 137, "MF 9                        " }
   , { 138, "MF K0 or KP (start of pulsg)" }
   , { 139, "MF K1                       " }
   , { 140, "MF K2                       " }
   , { 141, "MF S0 to ST (end of pulsing)" }
   , { 142, "MF S1                       " }
   , { 143, "MF S3                       " }
   , { 144, "ABCD signalling 144         " }
   , { 145, "ABCD signalling 145         " }
   , { 146, "ABCD signalling 146         " }
   , { 147, "ABCD signalling 147         " }
   , { 148, "ABCD signalling 148         " }
   , { 149, "ABCD signalling 149         " }
   , { 150, "ABCD signalling 150         " }
   , { 151, "ABCD signalling 151         " }
   , { 152, "ABCD signalling 152         " }
   , { 153, "ABCD signalling 153         " }
   , { 154, "ABCD signalling 154         " }
   , { 155, "ABCD signalling 155         " }
   , { 156, "ABCD signalling 156         " }
   , { 157, "ABCD signalling 157         " }
   , { 158, "ABCD signalling 158         " }
   , { 159, "ABCD signalling 159         " }
   , { 160, "Wink                        " }
   , { 161, "Wink off                    " }
   , { 162, "Incoming seizure            " }
   , { 163, "Seizure                     " }
   , { 164, "Unseize circuit             " }
   , { 165, "Continuity test             " }
   , { 166, "Default continuity tone     " }
   , { 167, "Continuity tone (single)    " }
   , { 168, "Continuity test send        " }
   , { 169, "169 ?                       " }
   , { 170, "Continuity verified         " }
   , { 171, "Loopback                    " }
   , { 172, "Old milliwatt tone (1000 Hz)" }
   , { 173, "New milliwatt tone (1004 Hz)" }
};

media_stream::media_stream(std::shared_ptr<packet> packet, std::map<std::string, std::map<std::string, std::string>>& map_port_payload_type_codec, std::map<std::string, std::map<std::string, std::map<std::string, std::string>>>& map_payload_type_options, unsigned session_id, const std::string& media_type, bool is_encrypted, const std::filesystem::path& output_path)
   : filename_base_("")
   , filename_media_("")
   , filename_csv_("")
   , video_frame_id_(0)
   , rtp_packet_count_(0)
   , rtp_timestamp_prev_(0)
   , rtp_timestamp_delta_(0)
   , rtp_time_delta_(0)
   , time_delta_expected_(0)
   , rtp_time_normalized_(0)
   , rtp_time_curr_(0)
   , rtp_time_prev_(0)
   , network_time_(0)
   , network_time_prev_(0)
   , network_time_normalized_(0)
   , network_time_delta_(0)
   , network_time_delta_normalized_sum_(0)
   , lost_packets_total_(0)
   , jitter_(0)
   , drift_(0)
   , marker_prev_(true)
   , marker_prev_dejittered_(true)
   , payload_type_prev_(0)
   , seq_num_prev_(0)
   , seq_num_gap_(0)
   , samples_prev_(0)
   , samples_prev_dejittered_(0)
   , capture_time_("")
   , media_extractor_audio_(NULL)
   , media_extractor_video_(NULL)
   , container_audio_(NULL)
   , container_video_(NULL)
   , map_port_payload_type_codec_(map_port_payload_type_codec)
   , map_media_type_payload_type_options_(map_payload_type_options)
   , session_id_(session_id)
   , sample_rate_(8000)
   , channels_(1)
   , media_type_(media_type)
   , is_encrypted_(is_encrypted)
   , output_path_(output_path) {
  std::string codec;

  if (!packet->internet_protocol()) return;
  if (!packet->transport_layer()) return;
  if (!packet->realtime_transport_protocol()) return;

  ip_address_src_ = packet->internet_protocol()->ip_address_src();
  ip_address_dst_ = packet->internet_protocol()->ip_address_dst();
  port_src_ = packet->transport_layer()->port_src();
  port_dst_ = packet->transport_layer()->port_dst();
  payload_type_ = packet->realtime_transport_protocol()->payload_type();
  ssrc_ = packet->realtime_transport_protocol()->ssrc();

  if (map_port_payload_type_codec_[port_dst_].count(payload_type_)) {
    codec = map_port_payload_type_codec_[port_dst_][payload_type_];
    if (std::string::npos != codec.find("opus")) {
       sample_rate_ = 48000;
       if (map_media_type_payload_type_options_[media_type_][payload_type_].count("maxplaybackrate")) sample_rate_ = stoi(map_media_type_payload_type_options_[media_type_][payload_type_]["maxplaybackrate"]);
    } else {
       if (map_media_type_payload_type_options_[media_type_][payload_type_].count("sample_rate")) sample_rate_ = stoi(map_media_type_payload_type_options_[media_type_][payload_type_]["sample_rate"]);
       else {
          const int rate = rtpmap_clock_rate(codec);
          if (rate > 0) sample_rate_ = rate;
       }
       if (map_media_type_payload_type_options_[media_type_][payload_type_].count("channels")) channels_ = stoi(map_media_type_payload_type_options_[media_type_][payload_type_]["channels"]);
    }
    channels_ = decoded_pcm_channels(codec, channels_);
  }
}

media_stream::~media_stream() {
  if (file_csv_.is_open()) {
    file_csv_.flush();
    file_csv_.close();
  }
  if (file_bytes_.is_open()) {
    file_bytes_.close();
    file_bytes_.flush();
  }
  if (container_audio_) { delete container_audio_; container_audio_ = NULL; }
  if (container_video_) {
    while (std::shared_ptr<packet> packet_dejittered = jitter_buffer_.Pop(true)) {
       uint8_t data_array[100000];
       size_t data_size_dejittered = 0;
       size_t payload_size = packet_dejittered->realtime_transport_protocol()->payload_size();

       if (payload_size > 0) media_extractor_video_->get_media(packet_dejittered->realtime_transport_protocol()->payload(), payload_size, &data_array[0], data_size_dejittered);
       if (data_size_dejittered > 0) {
          container_video_->WriteData(&data_array[0], data_size_dejittered, marker_prev_dejittered_);
       }
       marker_prev_dejittered_ = packet_dejittered->realtime_transport_protocol()->marker();
    }
    delete container_video_;
    container_video_ = NULL;
  }
  if (media_extractor_audio_) {
    delete media_extractor_audio_; media_extractor_audio_ = NULL;
  }
  if (media_extractor_video_) {
    delete media_extractor_video_; media_extractor_video_ = NULL;
  }
#if 0
  media_buffer_.clear();
#else
  data_size_ = 0;
#endif
  temp_buffer_.clear();
}

void media_stream::Process(std::shared_ptr<packet> packet, double network_time, std::string& capture_time) {
  unsigned l_uiTimeStamp = 0;
  uint16_t seq_num = 0;

  if (!packet->realtime_transport_protocol())
    return;
  l_uiTimeStamp = packet->realtime_transport_protocol()->timestamp();
  seq_num = packet->realtime_transport_protocol()->seq_num();

  //TBD - Add more qualifications (i.e packet count > 0, SSRC, . . . )
  if (global_options_.discard_duplicate_packets) {
    if ((packet->realtime_transport_protocol()->timestamp() == rtp_timestamp_prev_) &&
        (packet->realtime_transport_protocol()->seq_num() == seq_num_prev_)) {
       packet->mark_duplicate();
       return;
    }
  }

  capture_time_ = capture_time;
  network_time_ = network_time;
  rtp_packet_count_++;

  if (filename_base_.empty()) {
    std::ostringstream fileame_base;
    int width = (int)fileame_base.width();
    fileame_base << std::setfill('0') << std::setw(4) << session_id_;
    fileame_base.width(width);
    fileame_base << "_s_" << ip_address_src_.c_str()
                 <<   "_" << port_src_.c_str()
                 << "_d_" << ip_address_dst_.c_str()
                 <<   "_" << port_dst_.c_str();
    fileame_base << "_pt" << packet->realtime_transport_protocol()->payload_type().c_str();
    if (distinguish_ssrc_) fileame_base << "_" << ssrc_.c_str();
    filename_base_ = fileame_base.str();
  }
  ////////////////////////////////////////////////////////////////////////////////////////////////
  //Skip delta calculations if there is no previous packet or the SSRC changed
  if ((rtp_timestamp_prev_) && (ssrc_ == packet->realtime_transport_protocol()->ssrc())) {
    network_time_delta_ = (network_time_ - network_time_prev_);
    network_time_normalized_ += network_time_delta_;
    rtp_timestamp_delta_ = uint32_delta(l_uiTimeStamp, rtp_timestamp_prev_);
    //Glitches are likely retransmissions due to NACKs.
#if 0
    // In case of timestamp glitch use network time delta
    if (rtp_timestamp_delta_ < 0) {
       rtp_timestamp_delta_ = network_time_delta_ / GetRTPSecPerSample();
    }
#endif
    rtp_time_delta_ = ((double)rtp_timestamp_delta_ * GetRTPSecPerSample());
    rtp_time_normalized_ += rtp_time_delta_;

    seq_num_gap_ = uint16_delta(seq_num, seq_num_prev_);
    time_delta_expected_ = ((double ) samples_prev_ * seq_num_gap_ * GetRTPSecPerSample());
    network_time_delta_normalized_sum_ += (network_time_delta_ - time_delta_expected_);
    jitter_ = network_time_delta_ - rtp_time_delta_;
    drift_ = network_time_normalized_ - rtp_time_normalized_;
    if (seq_num_gap_ > 1) {
       lost_packets_total_ += (seq_num_gap_ - 1);
    }
  }
  //Update SSRC if it has changed
  if (ssrc_ != packet->realtime_transport_protocol()->ssrc()) {
    ssrc_ = packet->realtime_transport_protocol()->ssrc();
  }

  std::string payload_type = packet->realtime_transport_protocol()->payload_type();
  if ("audio" == media_type_) ProcessAudio(packet);
  if ("video" == media_type_) ProcessVideo(packet);

  network_time_prev_ = network_time_;
  rtp_timestamp_prev_ = l_uiTimeStamp;
  seq_num_prev_ = seq_num;
}

std::string media_stream::GetStatisticsHeader() {
  return "No., PCAP No., Capture Time, Timestamp, Sequence Number, SSRC, Payload Type, Marker, Network Time (s), RTP Time (s), Network Time Normalized (s), RTP Time Normalized (s), Network Time Delta (s),  Network Time Delta Normalized Sum (s), RTP Time Delta (s), Network Delay (s), Network Jitter (s), Network Drift (s), Payload Size, Timestamp Delta, Sequence Gap, Padding Flag, Average Bitrate (kbps)";
}

std::string media_stream::GetStatistics(std::shared_ptr<packet> packet) {
  //short silence = 0;
  //unsigned silence_size;
  std::ostringstream oss_cvs_stats;
  if (!packet->realtime_transport_protocol()) return "";

  rtp_time_curr_ = ((double)packet->realtime_transport_protocol()->timestamp() * GetRTPSecPerSample());
  char fill = oss_cvs_stats.fill();
  int  width = (int)oss_cvs_stats.width();
  if ((rtp_packet_count_ > 18) && ((packet->realtime_transport_protocol()->ssrc() == "0x48fb9392") || (packet->realtime_transport_protocol()->ssrc() == "0x81a25afc")))
  {
    rtp_packet_count_ = rtp_packet_count_;
  }
  oss_cvs_stats << rtp_packet_count_ << ", ";
  oss_cvs_stats << packet->packet_no() << ",";
  oss_cvs_stats << capture_time_.c_str() << ",";
  oss_cvs_stats << packet->realtime_transport_protocol()->timestamp() << ",";
  oss_cvs_stats << packet->realtime_transport_protocol()->seq_num() << ",";
  oss_cvs_stats << packet->realtime_transport_protocol()->ssrc() << ",";
  oss_cvs_stats.fill(fill);
  oss_cvs_stats.width(width);
  oss_cvs_stats << packet->realtime_transport_protocol()->payload_type() << ",";
  oss_cvs_stats.fill(fill);
  oss_cvs_stats.width(width);
  oss_cvs_stats << (packet->realtime_transport_protocol()->marker() ? 1 : 0) << ",";
  oss_cvs_stats << std::fixed << std::setprecision(6);
  oss_cvs_stats << network_time_ << ",";
  oss_cvs_stats << rtp_time_curr_ << ",";
  oss_cvs_stats << network_time_normalized_ << ",";
  oss_cvs_stats << rtp_time_normalized_ << ",";
  oss_cvs_stats << network_time_delta_ << ",";
  oss_cvs_stats << network_time_delta_normalized_sum_ << ",";
  oss_cvs_stats << rtp_time_delta_ << ",";
  oss_cvs_stats << 0.0f << ",";
  oss_cvs_stats << jitter_ << ",";
  oss_cvs_stats << drift_ << ",";
  oss_cvs_stats.fill(fill);
  oss_cvs_stats.width(width);
  oss_cvs_stats << std::dec << std::setw(3);
  oss_cvs_stats << packet->realtime_transport_protocol()->payload_size() << ",";
  payload_size_sum_ += (double)packet->realtime_transport_protocol()->payload_size();
  oss_cvs_stats << rtp_timestamp_delta_ << ",";
  oss_cvs_stats << seq_num_gap_ << ",";
  oss_cvs_stats << (int)packet->realtime_transport_protocol()->padding() << ",";
  oss_cvs_stats << ((network_time_normalized_ > 0.001) ? (payload_size_sum_ / network_time_normalized_ * 8 / 1024) : 0) << ",";
  return oss_cvs_stats.str();
#if 0
  if (packet->realtime_transport_protocol()->payload_type() == CMFTNOISE) {
    // Handle Comfort Noise
    if (rtp_timestamp_delta_ >= samples_prev_) {
       silence_size = rtp_timestamp_delta_ - samples_prev_;
       /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
       // Limit the amount of silence.
       // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
       // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
       // In one case the delta was observed to be over 100 hours!
       /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
       if (global_options_.enable_silence_padding) {
          for (i = 0; ((unsigned)i < silence_size) && ((unsigned)i < global_options_.silence_padding_limit); i++) {
             m_ossFileMedia.write(&silence, sizeof(short), 1);
          }
       }
       samples_prev_ = silence_size;
    }
  } else if (packet->realtime_transport_protocol()->payload_type() == Raw_T) {
    if (m_uRTPPayloadSize < MAX_PAYLOAD_SAMPLES) {
       m_ossFileMedia.write(packet->realtime_transport_protocol()->payload(), packet->realtime_transport_protocol()->payload_size(), 1);
    } else {
       // Warning / Error payload too large.
    }
    samples_prev_ = decodedSize;
  } else if (
    (packet->realtime_transport_protocol()->payload_type() == G729_T) ||
    (packet->realtime_transport_protocol()->payload_type() == G723_T) ||
    (packet->realtime_transport_protocol()->payload_type() == G711ULAW_T) ||
    (packet->realtime_transport_protocol()->payload_type() == G711_T) ||
    (packet->realtime_transport_protocol()->payload_type() == G726_T) ||
    (packet->realtime_transport_protocol()->payload_type() == G722_T) ||
    (packet->realtime_transport_protocol()->payload_type() == global_options_.m_ucPayloadType_G726) ||
    (packet->realtime_transport_protocol()->payload_type() == global_options_.m_ucPayloadType_GSMAMR) ||
    (packet->realtime_transport_protocol()->payload_type() == global_options_.m_ucPayloadType_AMRWB) ||
    (packet->realtime_transport_protocol()->payload_type() == global_options_.m_ucPayloadType_EVRC)
    ) {
      // Also Handle VAD - End of silence period
      // Handle case with or without Marker bit set (i.e. packet lost)
      //   the RTP timestamp delta reflects the silence period we need to reproduce.
      if ((unsigned)rtp_timestamp_delta_ >= samples_prev_) {
         silence_size = rtp_timestamp_delta_ - samples_prev_;
         /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
         // Limit the amount of silence.
         // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
         // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
         // In one case the delta was observed to be over 100 hours!
         /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
         if (global_options_.enable_silence_padding)
         {
            for (i = 0; ((unsigned)i < silence_size) && ((unsigned)i < global_options_.silence_padding_limit); i++)
            {
               m_ossFileMedia.write(&silence, sizeof(short), 1);
            }
         }
         samples_prev_ = silence_size;
      }
      else
      {
         *status = STATUS_ALGORITHM_ERROR1;
      }
      if (m_uRTPPayloadSize < MAX_PAYLOAD_SAMPLES)
      {
         m_FileMedia.Write(voiceBuffer, decodedSize * sizeof(short));
      }
      else
      {
         // Warning / Error payload too large.
      }
      samples_prev_ = decodedSize;
    }
    else if (packet->realtime_transport_protocol()->payload_type() == global_options_.m_ucPayloadType_RFC2833)
    {
      // See if we need to generate silence ahead of this digit.
      if (!InvalidTimestamp && ((unsigned)rtp_timestamp_delta_ >= samples_prev_))
      {
         silence_size = rtp_timestamp_delta_ - samples_prev_;
         /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
         // Limit the amount of silence.
         // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
         // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
         // In one case the delta was observed to be over 100 hours!
         /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
         if (global_options_.enable_silence_padding)
         {
            for (i = 0; ((unsigned)i < silence_size) && ((unsigned)i < global_options_.silence_padding_limit); i++)
            {
               m_FileMedia.Write(&silence, sizeof(short));
            }
         }
         samples_prev_ = silence_size;
      }
      else
      {
         // Tone overlaps previous audio frame
         *status = STATUS_ALGORITHM_ERROR2;
      }
      // Handle RFC2833 Events, Marker bit set AND New RTP Timestamp indicates start of new sequence
      if (m_bMarker && ((rtp_timestamp_delta_ && !InvalidTimestamp) || (firstPacketFlag == FIRST_PACKET) || ((firstPacketFlag == NOT_FIRST_PACKET) && (payload_type_prev_ != global_options_.m_ucPayloadType_RFC2833))))
      {
         rfc2833_duration_prev_ = 0;
         if ((rfc2833_.event >= 0) && (rfc2833_.event <= 15))
         {
            tone_init(rfc2833_.event, (uint16_t)rfc2833_.level);
         }
      }
      if (global_options_.enable_tone_generation)
      {
         if (rfc2833_.duration >= rfc2833_duration_prev_)
         {
            if ((rfc2833_.duration - rfc2833_duration_prev_) < PAYLOAD_BUFFER_MAX_SIZE)
            {
               if ((rfc2833_.event >= 0) && (rfc2833_.event <= 15))
               {
                  tone_generate_dual(voiceBuffer, (rfc2833_.duration - rfc2833_duration_prev_));
                  m_FileMedia.Write(voiceBuffer, (rfc2833_.duration - rfc2833_duration_prev_) * sizeof(short));
               }
            }
         }
         else
         {
            *status = STATUS_ALGORITHM_ERROR3;
         }
      }
      else
      {
         if (rfc2833_.duration >= rfc2833_duration_prev_)
         {
            silence_size = rfc2833_.duration - rfc2833_duration_prev_;
            /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
            // Limit the amount of silence.
            // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
            // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
            // In one case the delta was observed to be over 100 hours!
            /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
            if (global_options_.enable_silence_padding)
            {
               for (i = 0; ((unsigned)i < silence_size) && ((unsigned)i < global_options_.silence_padding_limit); i++)
               {
                  m_FileMedia.Write(&silence, sizeof(short));
               }
            }
         }
         else
         {
            *status = STATUS_ALGORITHM_ERROR4;
         }
      }
      samples_prev_ = rfc2833_.duration - rfc2833_duration_prev_;  // Use the latest value not the delta, tells us the running total of samples processed for this RFC-2833 sequence.
      rfc2833_duration_prev_ = rfc2833_.duration;
    }
    else
    {
      // Warning / Error invalid payload type.
    }
  }
#endif
}

void media_stream::ProcessAudio(std::shared_ptr<packet> packet) {
  //unsigned data_size = 0;
  unsigned silence_size = 0;
  int16_t mean = 0;
  bool is_tone_event = false;
  bool is_comfort_noise = false;
  unsigned media_buffer_offset = 0;
  std::ostringstream oss_rfc2833_event_info;

  if (!packet->realtime_transport_protocol()) return;
  std::string payload_type = packet->realtime_transport_protocol()->payload_type();
  std::string codec;
  if (map_port_payload_type_codec_[port_dst_].count(payload_type))
    codec = map_port_payload_type_codec_[port_dst_][payload_type];

  // TODO(Bob): We still need info from the media extractor even if we can't or do not want to decode.
  // if (!global_options_.disable_media_generation && !is_encrypted_ && !codec.empty())
  if (!codec.empty()) {
    if (std::string::npos != codec.find("PCMA")) { if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG711Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("PCMU")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG711Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("G721")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG726Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("G723")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG723Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("G729")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG729Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("G726")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG726Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("G722")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CG722Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    //   case CMFTNOISE:
    //      is_comfort_noise = true;
    else if (std::string::npos != codec.find("gsmfr")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CGSMFRObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("AMR-WB")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CAMRWBObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (std::string::npos != codec.find("AMR")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CGSMAMRObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    else if (codec.rfind("CN/", 0) == 0) {
      is_comfort_noise = true;
    }
    else if (std::string::npos != codec.find("EVRC") || std::string::npos != codec.find("EVS")) {
      // No extractor. Stats, CSV, and the raw payload are still written.
    }
    else if (std::string::npos != codec.find("opus")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new COpusObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    //      data_size = packet->payload_size();
    else if (std::string::npos != codec.find("iLBC")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CiLBCObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    //else if (string::npos != codec.find("EVS")) { if (NULL == media_extractor_audio_) media_extractor_audio_ = new CEVSObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    //}
    else if (std::string::npos != codec.find("telephone-event")) {
      /*TBD*/ is_tone_event = true;
      // Speech normally opens the PCM file. A stream that starts on a digit
      // has no decoder yet, so open the same 16-bit file here.
      if (container_audio_ == nullptr && filename_media_.empty() && !global_options_.disable_media_generation && !is_encrypted_) {
        filename_media_ = filename_base_ + ".telephone-event-" + std::to_string(sample_rate_) + "-" + std::to_string(channels_) + ".i16lin.pcm";
        if (global_options_.enable_wav) {
          filename_media_ += ".wav";
          container_audio_ = new ContainerWAVWriter(output_path_.string() + filename_media_, WAV_AUDIO_FORMAT_PCM, 16, sample_rate_);
        } else {
          container_audio_ = new container_audio(output_path_.string() + filename_media_, std::ios_base::out | std::ios_base::binary);
        }
      }
    }
    else if (std::string::npos != codec.find("speex")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CSpeexObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    //RED packets can contain various codecs, need to refactor so we can decode each sub-frame.  Perhaps optionally generate files for the redundant streams.
    else if (std::string::npos != codec.find("red")) {
      if (NULL == media_extractor_audio_) media_extractor_audio_ = new CRedObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
    }
    if ((NULL != media_extractor_audio_) && (filename_media_.empty())) {
#if defined(USE_EVS_CONTAINER)
       if (string::npos != codec.find("s")) {
          unsigned l_iPos = capture_time_.find(" ") + 1;
          string time_start = capture_time_.substr(l_iPos);
          for (size_t i = 0; i < time_start.length(); i++) {
             if (time_start[i] == ':') time_start[i] = '.';
          }
          filename_media_ = filename_base_ + "." + media_extractor_audio_->GetCoderLabel() + "-" + to_string((unsigned)sample_rate_) + "-" + to_string((unsigned)channels_) + ".evs";
          container_audio_ = new ContainerEVSWriter(filename_media_, 1);
       }
       else
#endif
         {
            filename_media_ = filename_base_ + "." + media_extractor_audio_->GetCoderLabel() + "-" + std::to_string(sample_rate_) + "-" + std::to_string(channels_) + media_extractor_audio_->GetCoderExtension();
            if (global_options_.enable_wav) {
               size_t l_iPos = capture_time_.find(" ") + 1;
              std::string time_start = capture_time_.substr(l_iPos);
               for (size_t i = 0; i < time_start.length(); i++) {
                  if (time_start[i] == ':') time_start[i] = '.';
               }
               filename_media_ += "." + time_start + ".wav";
               container_audio_ = new ContainerWAVWriter(output_path_.string() + filename_media_, WAV_AUDIO_FORMAT_PCM, 16, media_extractor_audio_->GetSampleRate());
            }
            else {
               container_audio_ = new container_audio(output_path_.string() + filename_media_, std::ios_base::out | std::ios_base::binary);
            }
         }
      }
   }
   if (!global_options_.disable_csv_generation) {
      if (filename_csv_.empty()) {
        filename_csv_ = output_path_.string() + filename_base_ + "." + codec.substr(0, codec.find_first_of("/")) + "-" + std::to_string((unsigned)sample_rate_) + "-" + std::to_string((unsigned)channels_) + ".csv";

        file_csv_ = std::ofstream(filename_csv_.c_str(), std::ofstream::out | std::ofstream::trunc);
        opus_toc_columns_ = opus_toc_csv_enabled(codec, is_encrypted_);
        if (file_csv_.is_open()) {
           file_csv_ << GetStatisticsHeader();
           if (opus_toc_columns_) file_csv_ << kOpusTocCsvHeader;
           file_csv_ << ", RFC2833 Event, RFC2833 End of Event, RFC2833 Duration, RFC2833 Event Volume, Comfort Noise Level, Abs Mean\n";
           file_csv_.flush();
        }

        //filename_bytes_ = filename_base_ + "." + media_extractor_audio_->GetCoderLabel() + "-" + to_string((unsigned)sample_rate_) + "-" + to_string((unsigned)channels_) + ".h";
        //file_bytes_ = ofstream(filename_bytes_.c_str(), std::ofstream::out | std::ofstream::trunc);
      }
   }
   if (!global_options_.disable_media_generation && !is_encrypted_) {
#if defined(USE_EVS_CONTAINER)
    if ((string::npos != media_extractor_audio_->GetCoderLabel().find("EVS")) && (!global_options_.disable_media_generation))
    {
     vector<uint8_t> linear_vector;
     media_extractor_audio_->GetMedia(packet->realtime_transport_protocol()->payload(), packet->realtime_transport_protocol()->payload_size(), &media_buffer_[0], data_size);
     media_extractor_audio_->SetRTPSamplesLastPacket(data_size);
     linear_vector.resize(data_size);

     container_audio_->WriteData(&media_buffer_[0], data_size);
     samples_prev_ = data_size;
     return;
    }
#endif
      // Process the current packet
      if ((NULL != media_extractor_audio_) && !is_tone_event && !is_comfort_noise)
      {
         // See if we need to generate silence ahead of this audio or tone event.
         if (global_options_.enable_silence_padding && (rtp_timestamp_delta_ > 0) && (rtp_timestamp_delta_ > static_cast<int>(samples_prev_)) && (samples_prev_ != 0))
         {
            silence_size = rtp_timestamp_delta_ - samples_prev_;
            /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
            // Limit the amount of silence.
            // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
            // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
            // In one case the delta was observed to be over 100 hours!
            /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
            //if (global_options_.enable_silence_padding)
            {
               //TBD - Handle case where we lost packets (sequence number gaps > 1)
               //TBD - Handle case where we have silence compression but no VAD indication (i.e. g.711)
               // Handle VAD - End of silence period
               // Handle case with or without Marker bit set (i.e. packet lost)
               //   the RTP timestamp delta reflects the silence period we need to reproduce.
               bool silence_active = media_extractor_audio_->GetSilenceActive();
               int rtp_samples_last_packet = media_extractor_audio_->GetRTPSamplesLastPacket();
               //silence_active is only set for VAD so this would not handle lost packets, gaps between tone events, etc.
               //if (silence_active /*|| (seq_num_gap_ > 1)*/)
               {
                  if (rtp_timestamp_delta_ > rtp_samples_last_packet)
                  {
                     silence_size = (rtp_timestamp_delta_ - rtp_samples_last_packet); //Size in samples
                     /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
                     // Limit the amount of silence.
                     // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
                     // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
                     // In one case the delta was observed to be over 100 hours!
                     /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
                     silence_size = (silence_size > global_options_.silence_padding_limit) ? global_options_.silence_padding_limit : silence_size;
                     silence_size *= 2; //Linear size in bytes
                     if (silence_size > 0)
                     {
                        memset(media_buffer_, 0, silence_size);
                     }
                  }
               }
            }
            samples_prev_ = silence_size;
         }
      }
      if (is_tone_event)
      {
         unsigned offset = 0;
         unsigned red_digit_offset = 0;

#if 0
         uint8_t l_ucTemp = RFC3833_EVENT(realtime_transport_protocol->payload() + offset);
         //This code for RFC-2198 is not valid yet.
         while ((l_ucTemp & 0x7f) == 0) //TBD global_options_.m_ucPayloadType_RFC2198)
         {
            if (l_ucTemp & 0x80)
            {
               offset += 4;  // index to next redundancy header
               red_digit_offset += 4;
            }
            else
            {
               offset += 1;  // index to first digit
            }
            l_ucTemp = RFC3833_EVENT(realtime_transport_protocol->payload() + offset);
      }
#endif
         // For now only handle the last digit and ignore the redundant ones.
         const uint8_t* tone_payload = packet->realtime_transport_protocol()->payload();
         const int tone_size = packet->realtime_transport_protocol()->payload_size();
         telephone_event_fields parsed;
         if (!parse_telephone_event(tone_payload ? tone_payload + offset + red_digit_offset : nullptr,
                                    tone_size - static_cast<int>(offset + red_digit_offset), parsed))
         {
            rfc2833_.event = 0;
            rfc2833_.end = false;
            rfc2833_.level = 0;
            rfc2833_.duration = 0;
         }
         else
         {
         rfc2833_.event = parsed.event;
         if (rfc2833_event_info.end() != rfc2833_event_info.find(rfc2833_.event))
         {
            oss_rfc2833_event_info << "(" << (int)rfc2833_.event << ") " << rfc2833_event_info.at(rfc2833_.event);
         }
         else
         {
            oss_rfc2833_event_info << "Unknown Event " << rfc2833_.event;
         }
         rfc2833_.end = parsed.end;
         rfc2833_.level = parsed.volume;
         rfc2833_.duration = parsed.duration;
         //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
         // A new event starts on the marker bit, a new timestamp, or a new event code.
         // Repeated end packets keep the same duration, so they add no samples.
         const unsigned tone_timestamp = packet->realtime_transport_protocol()->timestamp();
         // A retransmitted first packet still has the marker bit. Restart only
         // when this is a new timestamp or a new event code.
         const bool new_event = !rfc2833_active_ || tone_timestamp != rfc2833_timestamp_ ||
                                rfc2833_.event != rfc2833_event_active_;
         if (new_event)
         {
            rfc2833_duration_prev_ = 0;
            rfc2833_active_ = true;
            rfc2833_timestamp_ = tone_timestamp;
            rfc2833_event_active_ = rfc2833_.event;
            double frequency1 = 0;
            double frequency2 = 0;
            if (dtmf_frequencies(rfc2833_.event, frequency1, frequency2))
            {
               tone_generator_.initialize(frequency1, frequency2, rfc2833_.level, rfc2833_.level, sample_rate_);
            }
         }
         unsigned tone_samples = 0;
         if (rfc2833_.duration > rfc2833_duration_prev_)
         {
            tone_samples = rfc2833_.duration - rfc2833_duration_prev_;
         }
         if (global_options_.enable_tone_generation)
         {
            if (tone_samples > 0 && rfc2833_.event <= 15 && container_audio_ != nullptr)
            {
               // media_buffer_ is 100000 bytes. Generate mono chunks that fit, then
               // interleave. A duration jump can be up to 65535 samples.
               const unsigned channels = channels_ > 0 ? static_cast<unsigned>(channels_) : 1u;
               const unsigned max_chunk = static_cast<unsigned>(sizeof(media_buffer_) / sizeof(int16_t));
               unsigned remaining = tone_samples;
               while (remaining > 0)
               {
                  const unsigned chunk = remaining < max_chunk ? remaining : max_chunk;
                  int16_t* mono = reinterpret_cast<int16_t*>(media_buffer_);
                  tone_generator_.get(chunk, mono);
                  const uint8_t* out = media_buffer_;
                  unsigned bytes = chunk * static_cast<unsigned>(sizeof(int16_t));
                  if (channels > 1)
                  {
                     temp_buffer_.resize(static_cast<size_t>(channels) * chunk * sizeof(int16_t));
                     mono_to_stereo_interleaved_16s(mono, reinterpret_cast<int16_t*>(temp_buffer_.data()), chunk);
                     out = temp_buffer_.data();
                     bytes = channels * chunk * static_cast<unsigned>(sizeof(int16_t));
                  }
                  container_audio_->WriteData(out, bytes);
                  remaining -= chunk;
               }
            }
         }
         else
         {
            if (tone_samples > 0)
            {
               silence_size = tone_samples;
               silence_size = (silence_size > global_options_.silence_padding_limit) ? global_options_.silence_padding_limit : silence_size;
               /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
               // Limit the amount of silence.
               // This was added because of a Cisco scenario where it transmits voice, fax, then voice.
               // The delta timestamp between the last voice before fax sequence and first voice after fax sequence is HUGE.
               // In one case the delta was observed to be over 100 hours!
               /////////////////////////////////////////////////////////////////////////////////////////////////////////////////
               if (global_options_.enable_silence_padding && (silence_size > 0))
               {
                  silence_size *= 2; //Linear size in bytes
                  if (silence_size > sizeof(media_buffer_)) silence_size = sizeof(media_buffer_);
                  memset(media_buffer_, 0, silence_size);
               }
            }
         }
         samples_prev_ = tone_samples;
         if (rfc2833_.duration > rfc2833_duration_prev_) rfc2833_duration_prev_ = rfc2833_.duration;
         }
         //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
   }
      else
      {
         rfc2833_.event = 0;
         rfc2833_.end = false;
         rfc2833_.level = 0;
         rfc2833_.duration = 0;
         rfc2833_active_ = false;
         rfc2833_duration_prev_ = 0;
      }
      if (!is_tone_event && !is_comfort_noise && media_extractor_audio_ != nullptr)
      {
         const uint8_t* payload = packet->realtime_transport_protocol()->payload();
         int payload_size = packet->realtime_transport_protocol()->payload_size();
#if 0
         uint8_t data_array[5000];
         media_extractor_audio_->GetMedia(payload, payload_size, &data_array[0], data_size);
         media_buffer_.insert(media_buffer_.end(), &data_array[0], &data_array[data_size]);
         media_buffer_offset += data_size;
#else
         media_extractor_audio_->get_media(payload, payload_size, &media_buffer_[0], data_size_);
#endif
         media_extractor_audio_->SetRTPSamplesLastPacket(data_size_ >> 1);
#if 0
         if (data_size > 0)
         {
            IppStatus status;
            int16_t linear_array[5000];
            status = ippsAbs_16s((const int16_t*)&media_buffer_[media_buffer_offset - data_size], (int16_t*)&linear_array[0], (data_size >> 1));
            status = ippsMean_16s_Sfs((const int16_t*)&linear_array[0], (data_size >> 1), &mean, 0);
         }
#endif
      }
      //Add to silence processing?
      if (is_comfort_noise)
      {
         const uint8_t* noise = packet->realtime_transport_protocol()->payload();
         if (noise != nullptr && packet->realtime_transport_protocol()->payload_size() > 0) {
            ComfortNoisePayload.Level = -((int)COMFORT_NOISE_LEVEL(noise));
         }
      }
      else
      {
         ComfortNoisePayload.Level = 0;
      }
   }
   if (!global_options_.disable_csv_generation)
   {
     std::ostringstream oss_cvs_stats;
      oss_cvs_stats << GetStatistics(packet);
      if (opus_toc_columns_) {
         if (std::string::npos != codec.find("opus")) {
            const uint8_t* opus_payload = packet->realtime_transport_protocol()->payload();
            const int opus_size = packet->realtime_transport_protocol()->payload_size();
            oss_cvs_stats << opus_toc_csv_fields(opus_payload, opus_size);
         } else {
            oss_cvs_stats << kOpusTocCsvEmpty;
         }
      }
      if (!oss_rfc2833_event_info.str().empty()) {
         oss_cvs_stats
            << "\"" << oss_rfc2833_event_info.str() << "\"" 
            << "," << rfc2833_.end
            << "," << rfc2833_.duration
            << "," << rfc2833_.level
            << "," << ComfortNoisePayload.Level
            << "," << mean;
      }
      if (!file_csv_.is_open()) file_csv_.open((output_path_.string() + filename_csv_).c_str(), std::ofstream::out | std::ofstream::trunc);
      if (file_csv_.is_open()) {
         file_csv_ << oss_cvs_stats.str() << "\n";
         file_csv_.flush();
      }
  }
  if (!global_options_.disable_media_generation && !is_encrypted_ &&
      (std::string::npos != codec.find("EVS") || std::string::npos != codec.find("EVRC"))) {
    const uint8_t* raw = packet->realtime_transport_protocol()->payload();
    const int raw_size = packet->realtime_transport_protocol()->payload_size();
    if (raw != nullptr && raw_size > 0) {
      if (filename_bytes_.empty()) {
        const auto slash = codec.find('/');
        const std::string label = slash == std::string::npos ? codec : codec.substr(0, slash);
        filename_bytes_ = filename_base_ + "." + label + "-" + std::to_string(static_cast<unsigned>(sample_rate_)) + "-" + std::to_string(static_cast<unsigned>(channels_)) + ".rtp-payload";
        file_bytes_ = std::ofstream((output_path_.string() + filename_bytes_).c_str(), std::ofstream::out | std::ofstream::binary | std::ofstream::trunc);
      }
      if (file_bytes_.is_open()) {
        file_bytes_.write(reinterpret_cast<const char*>(raw), raw_size);
        file_bytes_.flush();
      }
    }
  }
  if (!global_options_.disable_media_generation && !is_encrypted_) {
    if (!is_tone_event && !is_comfort_noise && media_extractor_audio_ != nullptr) {
      unsigned offset = 0;
      if ((NULL != container_audio_)  && (!global_options_.disable_media_generation) && (rtp_time_normalized_ > 0)) {
#if 0
        offset = ((unsigned)(rtp_time_normalized_ * 8000 + 0.5)) * 2;
#else
        offset = ((unsigned)(rtp_time_normalized_ * sample_rate_ + 0.5)) * 2;
#endif
      }
      if (data_size_ + silence_size) container_audio_->WriteData(&media_buffer_[0], (data_size_ + silence_size), offset);
        samples_prev_ = (data_size_ + silence_size) >> 1;
    }
  }
}

void media_stream::ProcessVideo(std::shared_ptr<packet> packet) {
  std::string   codec;
  std::map<std::string, std::string>  options;
  //unsigned data_size = 0;
  //unsigned data_size_dejittered = 0;
  std::shared_ptr<class packet> packet_dejittered;

  if (!packet->realtime_transport_protocol()) return;
  std::string payload_type = packet->realtime_transport_protocol()->payload_type();
  if (map_port_payload_type_codec_[port_dst_].count(payload_type)) codec = map_port_payload_type_codec_[port_dst_][payload_type];
  // TODO(Bob): We still need info from the media extractor even if we can't or do not want to decode.
  // if (!global_options_.disable_media_generation && !is_encrypted_)
  {
    jitter_buffer_.Push(packet);
    packet_dejittered = jitter_buffer_.Pop();

    if (!codec.empty() && (nullptr != packet))
    {
       if (std::string::npos != codec.find("H261"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new CH261Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
       else if (std::string::npos != codec.find("MP4V-ES"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new CMPEG4VideoObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
       else if (std::string::npos != codec.find("H263"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new CH263Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
       else if (std::string::npos != codec.find("H264"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new CH264VideoObj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
       else if (std::string::npos != codec.find("VP8"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new CVP8Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
       else if (std::string::npos != codec.find("VP9"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new CVP9Obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
       else if (std::string::npos != codec.find("AV1"))
       {
         if (NULL == media_extractor_video_) media_extractor_video_ = new av1obj(packet, codec, map_media_type_payload_type_options_[media_type_][payload_type]);
       }
    }
  }
  // TBD - Do not create files until we successfully process a packet to better handle wrong codecs / encrypted media.
  if (filename_csv_.empty())
  {
    if (!global_options_.disable_csv_generation)
    {
       filename_csv_ = filename_base_ + "." + codec.substr(0, codec.find_first_of("/")) + ".csv";
       file_csv_ = std::ofstream((output_path_.string() + filename_csv_).c_str(), std::ofstream::out | std::ofstream::trunc);
       if (file_csv_.is_open())
       {
          file_csv_ << GetStatisticsHeader();
          file_csv_ << ", RTCP Feedback, Packet Info, Video Frame ID, Network Frame Rate (fps), RTP Frame Rate (fps), Key Frame Time Delta (sec), PLI, FIR, IDR, NACK, Key, Width, Height, Network Frame Rate Average (fps), RTP Frame Rate Average (fps)\n";
          file_csv_.flush();
       }
    }
  }
  if (!global_options_.disable_media_generation && !is_encrypted_ && (NULL != media_extractor_video_))
  {
    if (filename_media_.empty())
    {
      filename_media_ = filename_base_ + "." + media_extractor_video_->GetCoderLabel() + media_extractor_video_->GetCoderExtension();
      if (std::string::npos != media_extractor_video_->GetCoderLabel().find("VP"))
      {
        filename_media_ += ".ivf";
        container_video_ = new ContainerIVF(output_path_.string() + filename_media_, media_extractor_video_->GetCoderLabel());
      }
      else
      {
        container_video_ = new container_video(output_path_.string() + filename_media_, std::ios_base::out | std::ios_base::binary);
      }
    }
    //int index = (rtp_packet_count_ + 1);
    if (nullptr != packet_dejittered)
    {
      //uint8_t data_array[1000000];
      if (packet_dejittered->realtime_transport_protocol()->payload_size() > 0)
      {
#if 0
        media_extractor_video_->GetMedia(packet_dejittered->realtime_transport_protocol()->payload(), packet_dejittered->realtime_transport_protocol()->payload_size(), &data_array[0], data_size_dejittered);
#else
        media_extractor_video_->get_media(packet_dejittered->realtime_transport_protocol()->payload(), packet_dejittered->realtime_transport_protocol()->payload_size(), &media_buffer_[0], data_size_);
#endif
      }
      else
      {
       std::cout << packet_dejittered->realtime_transport_protocol()->payload_size(); // All padding??
      }
      //media_buffer_.insert(media_buffer_.end(), &data_array[0], &data_array[data_size_dejittered]);
      //if (marker_prev_dejittered_) video_frame_id_++;
    }
  }
  if (!global_options_.disable_csv_generation)
  {
    std::ostringstream oss_cvs_stats;
    oss_cvs_stats << GetStatistics(packet).c_str();
    bool is_start_of_key_frame = false;
    unsigned width = 0;
    unsigned height = 0;
    std::string packet_info;
    //         vector<uint8_t> media_buffer;
    //         media_buffer.resize(65535);
    if (!global_options_.disable_media_generation && !is_encrypted_)
    {
      if (media_extractor_video_ != nullptr && packet->realtime_transport_protocol()->payload_size() > 0)
      {
        size_t data_size = 0;
        media_extractor_video_->get_media(packet->realtime_transport_protocol()->payload(), packet->realtime_transport_protocol()->payload_size(), nullptr /*&media_buffer[0]*/, data_size);
      }
      else
      {
        std::cout << packet->realtime_transport_protocol()->payload_size(); // All padding??
      }
      //         media_buffer.clear();
      // Can't rely on marker if out of order
      if (rtp_timestamp_prev_ != packet->realtime_transport_protocol()->timestamp())
      {
        if ((packets_per_frame_ > 0) && (packets_per_idr_frame_ > 0) && (packets_per_frame_ == packets_per_idr_frame_))
        {
          idr_count_++;
        }
        packets_per_frame_ = 0;
        packets_per_idr_frame_ = 0;
        check_new_frame_sequence_for_key_frame_ = true;
        video_frame_id_++;
        video_frame_rate_network_ = (network_time_delta_ > 0.01) ? (1 / network_time_delta_) : video_frame_rate_network_;
        video_frame_rate_rtp_ = (rtp_time_delta_ > 0.01) ? (1 / rtp_time_delta_) : video_frame_rate_rtp_;
      }
      if (NULL != media_extractor_video_)
      {
        if (check_new_frame_sequence_for_key_frame_)
        {
          if (is_start_of_key_frame = media_extractor_video_->is_part_of_key_frame())
          {
            check_new_frame_sequence_for_key_frame_ = false;
            key_count_++;
            key_frame_time_delta_ = network_time_normalized_ - key_frame_time_prev_;
            key_frame_time_prev_ = network_time_normalized_;
          }
        }
        packets_per_frame_++;
        // TBD - Valid for H.264 but not VPx
        packets_per_idr_frame_ += (media_extractor_video_->is_part_of_key_frame() || media_extractor_video_->is_part_of_idr_frame()) ? 1 : 0;
        width = media_extractor_video_->GetWidth();
        height = media_extractor_video_->GetHeight();
        packet_info = media_extractor_video_->packet_info();
      }
    }
    frame_rate_sum_network_ += video_frame_rate_network_;
    frame_rate_sum_rtp_ += video_frame_rate_rtp_;
    //if (string::npos != rtcp_feedback_.find("PLI")) pli_count_++;
    //if (string::npos != rtcp_feedback_.find("FIR")) fir_count_++;
    //if (string::npos != rtcp_feedback_.find("NACK")) (nack_count_+= nack_count());
    oss_cvs_stats << "\"" << rtcp_feedback_ << "\""; rtcp_feedback_.clear();
    oss_cvs_stats << "," << packet_info;
    oss_cvs_stats << "," << video_frame_id_;
    //oss_cvs_stats << "," << "\"" << "=IF(Z" << index << "=1,IF(M" << index << ">0,1/M" << index << ",0),AB" << (index-1) << ")" << "\""; //Network Frame Rate
    //oss_cvs_stats << "," << "\"" << "=IF(Z" << index << "=1,IF(O" << index << ">0,1/O" << index << ",0),AC" << (index - 1) << ")" << "\""; //RTP Frame Rate
    oss_cvs_stats << "," << video_frame_rate_network_;
    oss_cvs_stats << "," << video_frame_rate_rtp_;
    oss_cvs_stats << "," << key_frame_time_delta_;
    oss_cvs_stats << "," << pli_count_;
    oss_cvs_stats << "," << fir_count_;
    oss_cvs_stats << "," << idr_count_;
    oss_cvs_stats << "," << nack_count_;
    oss_cvs_stats << "," << key_count_;
    oss_cvs_stats << "," << width;
    oss_cvs_stats << "," << height;
    oss_cvs_stats << "," << (frame_rate_sum_network_ / (double)rtp_packet_count_);
    oss_cvs_stats << "," << (frame_rate_sum_rtp_ / (double)rtp_packet_count_);
    marker_prev_ = packet->realtime_transport_protocol()->marker();
    samples_prev_ = data_size_;
    if (file_csv_.is_open())
    {
      file_csv_ << oss_cvs_stats.str() << "\n";
      file_csv_.flush();
    }
  }
  if (!global_options_.disable_media_generation && !is_encrypted_ && media_extractor_video_ != nullptr)
  {
    if (global_options_.enable_packet_arrays && !media_extractor_video_->packet_bytes().empty())
    {
      if (filename_bytes_.empty())
      {
        filename_bytes_ = filename_base_ + "." + media_extractor_video_->GetCoderLabel() + ".h";
        file_bytes_ = std::ofstream((output_path_.string() + filename_bytes_).c_str(), std::ofstream::out | std::ofstream::trunc);
      }
      if (file_bytes_.is_open())
      {
        file_bytes_ << media_extractor_video_->packet_bytes();
        file_bytes_.flush();
      }
    }
    if ((container_video_) && (nullptr != packet_dejittered))
    {
      uint16_t width = media_extractor_video_->GetWidth();
      uint16_t height = media_extractor_video_->GetHeight();
      if ((width > 0) && (height > 0))
      {
        container_video_->SetWidth(width);
        container_video_->SetHeight(height);
      }
#if 0
      if (data_size_dejittered > 0)
      {
        container_video_->WriteData(&media_buffer_[0], data_size_dejittered, marker_prev_dejittered_);
        media_buffer_.clear();
      }
      marker_prev_dejittered_ = packet_dejittered->realtime_transport_protocol()->marker();
      samples_prev_dejittered_ = data_size_dejittered;
#else
      if (data_size_ == 0 && codec.find("H263") != std::string::npos &&
          packet_dejittered->realtime_transport_protocol()->payload_size() > 0) {
        const size_t raw_size = packet_dejittered->realtime_transport_protocol()->payload_size();
        if (raw_size <= sizeof(media_buffer_)) {
          std::memcpy(media_buffer_, packet_dejittered->realtime_transport_protocol()->payload(), raw_size);
          data_size_ = raw_size;
        }
      }
      if (data_size_ > 0)
      {
        container_video_->WriteData(&media_buffer_[0], data_size_, marker_prev_dejittered_);
      }
      marker_prev_dejittered_ = packet_dejittered->realtime_transport_protocol()->marker();
      samples_prev_dejittered_ = data_size_;
#endif
    }
  }
}

double media_stream::GetRTPSecPerSample()
{
   if (NULL != media_extractor_audio_) return media_extractor_audio_->GetRTPSecPerSample();
   if (NULL != media_extractor_video_) return media_extractor_video_->GetRTPSecPerSample();
   return 0.0;
}

void media_stream::set_rtcp_feedback(const std::string& feedback)
{
   rtcp_feedback_ = feedback;
   pli_count_ += ((std::string::npos != rtcp_feedback_.find("PLI")) ? 1 : 0);
   fir_count_ += ((std::string::npos != rtcp_feedback_.find("FIR")) ? 1 : 0);
   struct
   {
     std::string sender_ssrc;
     std::string media_ssrc;
      int seq_num = 0;
      int count = 0;
   } nack;
   //  RTPFB[Generic NACK( 0xbd06c0b7, 0x00000000, 65308, 0 )] RTPFB[TMMBR]
   const std::string nack_start = "NACK ( ";
   const std::string nack_separator = ", ";
   const std::string nack_terminator = " )";
   size_t found = rtcp_feedback_.find(nack_start);
   if (found != std::string::npos)
   {
      size_t start = found + nack_start.length();
      size_t size = rtcp_feedback_.find_first_of(nack_separator, start) - start;
      nack.sender_ssrc = rtcp_feedback_.substr(start,  size);
      start += size + nack_separator.length();
      size = rtcp_feedback_.find_first_of(nack_separator, start) - start;
      nack.media_ssrc = rtcp_feedback_.substr(start, size);
      start += size + nack_separator.length();
      size = rtcp_feedback_.find_first_of(nack_separator, start) - start;
      nack.seq_num = stoi(rtcp_feedback_.substr(start, size));
      start += size + nack_separator.length();
      size = rtcp_feedback_.find_first_of(nack_terminator, start) - start;
      nack.count = stoi(rtcp_feedback_.substr(start, size));
#if 1
      for (unsigned i = (unsigned)nack.count; i != 0; i >>= 1)
      {
         if (i & 1) nack_count_++;
      }
#endif
      nack_count_ += 1;
   }
}

unsigned session::count_ = 0;

session::session(class std::shared_ptr<packet> packet, const std::filesystem::path& output_path)
   : map_port_payload_type_codec_(global_map_port_payload_type_codec_)
   , streams_reported_(0)
   , output_path_(output_path)
{
   //   if (!codec.empty() && options.size()) map_media_type_payload_type_options_[payload_type] = options;

   if (!packet->internet_protocol()) return;
   if (!packet->session_initiation_protocol()) return;

   ip_address_src_ = packet->internet_protocol()->ip_address_src();
   ip_address_dst_ = packet->internet_protocol()->ip_address_dst();
   has_sdp_info_ = packet->session_initiation_protocol()->has_sdp();
   from_ = packet->session_initiation_protocol()->From();
   to_ = packet->session_initiation_protocol()->To();
   call_id_ = packet->session_initiation_protocol()->CallID();
   port_dst_audio_rtp_ = packet->session_initiation_protocol()->media_port("audio");
   port_dst_video_rtp_ = packet->session_initiation_protocol()->media_port("video");
   port_dst_audio_rtcp_ = packet->session_initiation_protocol()->control_port("audio");
   port_dst_video_rtcp_ = packet->session_initiation_protocol()->control_port("video");
   port_dst_audio_rtcp_mux_ = packet->session_initiation_protocol()->port_rtcp_mux("audio");
   port_dst_video_rtcp_mux_ = packet->session_initiation_protocol()->port_rtcp_mux("video");
#if 0 //Move to where SIP / SDP is inserted to session object
   packet->session_initiation_protocol()->codec_info(map_port_payload_type_codec_, map_media_type_payload_type_options_);
#endif
   id_ = count_++;
   if (!file_sdp_.is_open() && (!global_options_.disable_csv_generation) && (!global_options_.disable_media_generation))
   {
     std::ostringstream fileame_base;
      int width = (int)fileame_base.width();
      fileame_base << std::setfill('0') << std::setw(4) << id_;
      fileame_base.width(width);
      fileame_base << "_" << call_id_.c_str();
     std::string filename_sdp_ = fileame_base.str() + ".sdp.txt";
      file_sdp_ = std::ofstream((output_path_.string() + filename_sdp_).c_str(), std::ofstream::out | std::ofstream::trunc);
   }
#if 0 //Only write SIP /SDP when inserting SIP packet into session.
   file_sdp_ << packet->session_initiation_protocol()->sip_sdp();
#endif
}

session::session(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options, const std::filesystem::path& output_path)
   : has_sdp_info_(false)
   , streams_reported_(0)
   , output_path_(output_path)
{
   class media_stream* media_stream = NULL;

   if (!packet->internet_protocol()) return;
   if (!packet->realtime_transport_protocol()) return;

   ip_address_src_ = packet->internet_protocol()->ip_address_src();
   ip_address_dst_ = packet->internet_protocol()->ip_address_dst();

  std::string payload_type = packet->realtime_transport_protocol()->payload_type();
  std::string media_type = global_map_codec_media_type::at(codec);
   map_port_media_type_[packet->transport_layer()->port_dst()] = media_type;
   if (!map_port_payload_type_codec_[packet->transport_layer()->port_dst()].count(payload_type)) map_port_payload_type_codec_[packet->transport_layer()->port_dst()][payload_type] = codec;
   id_ = count_++;
   if (global_map_port_payload_type_options_[packet->transport_layer()->port_dst()].count(payload_type)) map_media_type_payload_type_options_[media_type][payload_type] = global_map_port_payload_type_options_[packet->transport_layer()->port_dst()][payload_type];
   for (auto *entry : media_streams_)
   {
      if (entry->belongs_to(packet))
      {
         media_streams_.push_back(media_stream);
         return;
      }
   }
   if (!codec.empty() && options.size()) map_media_type_payload_type_options_[media_type][payload_type] = options;
   if ("audio" == media_type)
   {
      port_dst_audio_rtp_ = packet->transport_layer()->port_dst();
      media_stream = new class media_stream(packet, map_port_payload_type_codec_, map_media_type_payload_type_options_, id_, media_type, port_encrypted(port_dst_audio_rtp_), output_path_);
      if (NULL == media_stream) return;
      media_streams_.push_back(media_stream);
   }
   if ("video" == media_type)
   {
      port_dst_video_rtp_ = packet->transport_layer()->port_dst();
      media_stream = new class media_stream(packet, map_port_payload_type_codec_, map_media_type_payload_type_options_, id_, media_type, port_encrypted(port_dst_video_rtp_), output_path_);
      if (NULL == media_stream) return;
      if (ssrc_chains_ && packet->transport_layer()) {
         media_stream->set_canonical_ssrc(ssrc_chain_canonical(
             *ssrc_chains_,
             packet->internet_protocol()->ip_address_src(),
             std::stoi(packet->transport_layer()->port_src()),
             packet->internet_protocol()->ip_address_dst(),
             std::stoi(packet->transport_layer()->port_dst()),
             packet->realtime_transport_protocol()->payload_type(),
             packet->realtime_transport_protocol()->ssrc()));
      }
      media_streams_.push_back(media_stream);
   }
}

session::~session()
{
   if (file_sdp_.is_open()) file_sdp_.close();
   for (auto it = media_streams_.begin(); it != media_streams_.end(); it++)
   {
      delete (*it);
   }
   media_streams_.clear();
   //media_streams_.erase(media_streams_.begin(), media_streams_.end());
   count_--;
}

void session::set_ssrc_chains(const std::map<std::string, std::string>* chains) {
   ssrc_chains_ = chains;
   if (!chains) return;
   for (auto it = media_streams_.begin(); it != media_streams_.end(); it++) {
      media_stream* stream = *it;
      if (!stream || stream->port_src().empty()) continue;
      stream->set_canonical_ssrc(ssrc_chain_canonical(
          *chains,
          stream->ip_address_src(),
          std::stoi(stream->port_src()),
          stream->ip_address_dst(),
          std::stoi(stream->port_dst()),
          stream->payload_type(),
          stream->ssrc()));
   }
}

void session::apply_port_encryption(const std::map<std::string, bool>& ports) {
   for (const auto& entry : ports) map_port_encrypted_[entry.first] = entry.second;
   for (media_stream* stream : media_streams_) {
      if (stream == nullptr) continue;
      stream->set_encrypted(port_encrypted(stream->port_dst()));
   }
}

void session::insert(class std::shared_ptr<packet> packet, double network_time, std::string& capture_time)
{
   // Ports for offerer / answerer
//   map<string, map<string, string>> media_ports; // ["offer", "answer"]["audio", "video"] = "port"

   if (!packet->session_initiation_protocol()) return;

   network_time_ = network_time;
   if ((packet->session_initiation_protocol()->RequestINVITE()) || (packet->session_initiation_protocol()->RequestPRACK()))
   {
//      ip_address_src_ = packet->session_initiation_protocol()->ConnectionAddress();
//      media_ports["offer"]["audio"] = packet->session_initiation_protocol()->media_port("audio");
//      media_ports["offer"]["video"] = packet->session_initiation_protocol()->media_port("video");
//      map_port_media_type_[packet->session_initiation_protocol()->media_port("audio")] = "audio";
//      map_port_media_type_[packet->session_initiation_protocol()->media_port("video")] = "video";
      packet->session_initiation_protocol()->codec_info(map_port_payload_type_codec_, map_media_type_payload_type_options_);
      map_port_media_type_ = packet->session_initiation_protocol()->map_port_media_type();
      map_port_encrypted_ = packet->session_initiation_protocol()->map_port_encrypted();
   }
   else if (packet->session_initiation_protocol()->Status200_OK() && (packet->session_initiation_protocol()->CallID() == call_id_))
   {
//      ip_address_dst_ = packet->session_initiation_protocol()->ConnectionAddress();
//      media_ports["answer"]["audio"] = packet->session_initiation_protocol()->media_port("audio");
//      media_ports["answer"]["video"] = packet->session_initiation_protocol()->media_port("video");
//      map_port_media_type_[packet->session_initiation_protocol()->media_port("audio")] = "audio";
//      map_port_media_type_[packet->session_initiation_protocol()->media_port("video")] = "video";
      packet->session_initiation_protocol()->codec_info(map_port_payload_type_codec_, map_media_type_payload_type_options_);
//      map_port_encrypted_[packet->session_initiation_protocol()->media_port("audio")] = packet->session_initiation_protocol()->port_encrypted(packet->session_initiation_protocol()->media_port("audio"));
//      map_port_encrypted_[packet->session_initiation_protocol()->media_port("video")] = packet->session_initiation_protocol()->port_encrypted(packet->session_initiation_protocol()->media_port("video"));
      map_port_media_type_ = packet->session_initiation_protocol()->map_port_media_type();
      map_port_encrypted_ = packet->session_initiation_protocol()->map_port_encrypted();
   }
   else
   {
      //Not SIP 'INVITE' or '200 OK'
      return;
   }
   //Might not be able to do this for SIP so move to RTP
#if 0
   //If we have the two endpoint addresses / ports, create the media session items to handle the media for both directions.
   if (!ip_address_src_.empty() && !ip_address_dst_.empty())
   {
      media_stream* media_stream;

      if ((!media_port_audio_src.empty() && !media_port_audio_dst.empty()) ||
            (!media_port_video_src.empty() && !media_port_video_dst.empty()))
      {
         media_stream = new class media_stream(session_initiation_protocol, packet_no_, map_port_payload_type_codec_, map_media_type_payload_type_options_, id_);

         if (NULL == media_stream) return;
         media_streams_[media_streams_.size()] = media_stream;
      }
   }
#endif
#if 0 //Already done when creating the session object
   if (!file_sdp_.is_open())
   {
      ostringstream fileame_base;
      int width = (int)fileame_base.width();
      fileame_base << setfill('0') << setw(4) << id_;
      fileame_base.width(width);
      fileame_base << "_" << call_id_.c_str();
      string filename_sdp_ = fileame_base.str() + ".sdp.txt";
      file_sdp_ = ofstream(filename_sdp_.c_str(), std::ofstream::out | std::ofstream::trunc);
   }
#endif
   if (file_sdp_.is_open())
   {
      file_sdp_ << packet->session_initiation_protocol()->sip_sdp();
   }
}

void session::insert(class std::shared_ptr<packet> packet, double network_time, std::string& capture_time, std::string& codec, std::map<std::string, std::string>& options, bool& new_stream_added)
{
   if (!packet->realtime_transport_protocol()) return;

   new_stream_added = false;
   network_time_ = network_time;
  std::string media_type = global_map_codec_media_type::at(codec);
  std::string payload_type = packet->realtime_transport_protocol()->payload_type();
   if (!map_port_payload_type_codec_[packet->transport_layer()->port_dst()].count(payload_type)) map_port_payload_type_codec_[packet->transport_layer()->port_dst()][payload_type] = codec;
   if (options.size()) map_media_type_payload_type_options_[media_type][payload_type] = options;
   if (!media_streams_.empty())
   {
      // Exact SSRC first, so an older layer cannot take a packet that
      // belongs to a newer stream on the same port.
      for (auto it = media_streams_.begin(); it != media_streams_.end(); it++)
      {
         if (!(*it)->belongs_to(packet)) continue;
         (*it)->Process(packet, network_time_, capture_time);
         return;
      }
      if (ssrc_chains_ && packet->internet_protocol() && packet->transport_layer())
      {
         const std::string canonical = ssrc_chain_canonical(
             *ssrc_chains_,
             packet->internet_protocol()->ip_address_src(),
             std::stoi(packet->transport_layer()->port_src()),
             packet->internet_protocol()->ip_address_dst(),
             std::stoi(packet->transport_layer()->port_dst()),
             packet->realtime_transport_protocol()->payload_type(),
             packet->realtime_transport_protocol()->ssrc());
         for (auto it = media_streams_.begin(); it != media_streams_.end(); it++)
         {
            if ((*it)->ip_address_src() != packet->internet_protocol()->ip_address_src()) continue;
            if ((*it)->ip_address_dst() != packet->internet_protocol()->ip_address_dst()) continue;
            if ((*it)->port_src() != packet->transport_layer()->port_src()) continue;
            if ((*it)->port_dst() != packet->transport_layer()->port_dst()) continue;
            if ((*it)->canonical_ssrc() != canonical) continue;
            (*it)->Process(packet, network_time_, capture_time);
            return;
         }
      }
   }
   // Comfort noise alone does not start a stream. A telephone-event can: the
   // digit may arrive before the first speech packet.
   if (std::string::npos != codec.find("CN")) return;
   //If we did not find a corresponding media stream create a new one.
   media_stream* media_stream = new class media_stream(packet, map_port_payload_type_codec_, map_media_type_payload_type_options_, id_, media_type, port_encrypted(get_port(media_type)), output_path_);
   if (NULL == media_stream) return;
   if (ssrc_chains_ && packet->internet_protocol() && packet->transport_layer()) {
      media_stream->set_canonical_ssrc(ssrc_chain_canonical(
          *ssrc_chains_,
          packet->internet_protocol()->ip_address_src(),
          std::stoi(packet->transport_layer()->port_src()),
          packet->internet_protocol()->ip_address_dst(),
          std::stoi(packet->transport_layer()->port_dst()),
          packet->realtime_transport_protocol()->payload_type(),
          packet->realtime_transport_protocol()->ssrc()));
   }
   for (auto it = media_streams_.begin(); it != media_streams_.end(); it++) {
      if ((*it)->ip_address_src() == packet->internet_protocol()->ip_address_src() &&
          (*it)->ip_address_dst() == packet->internet_protocol()->ip_address_dst() &&
          (*it)->port_src() == packet->transport_layer()->port_src() &&
          (*it)->port_dst() == packet->transport_layer()->port_dst() &&
          (*it)->payload_type() == packet->realtime_transport_protocol()->payload_type()) {
         media_stream->set_distinguish_ssrc(true);
         break;
      }
   }
   new_stream_added = true;
   media_streams_.push_back(media_stream);
   if (("audio" == media_type) ||
       ("video" == media_type))
   {
      media_stream->Process(packet, network_time_, capture_time);
   }
}

bool session::belongs_to(std::shared_ptr<packet> packet)
{
   if (!packet->internet_protocol()) return false;
   if (!packet->transport_layer()) return false;

   if (packet->session_initiation_protocol())
   {
      if (!has_sdp_info_ || !packet->session_initiation_protocol()->has_sdp()) return false; //???????
      if (call_id_ != packet->session_initiation_protocol()->CallID()) return false;
      if (from_ != packet->session_initiation_protocol()->From()) return false;
      if (to_ != packet->session_initiation_protocol()->To()) return false;
      return true;
   }

   // TBD - Use media SSRC
   if (packet->realtime_transport_protocol())
   {
      //Step though all the media streams and see if this packet belongs.
      //Handle case where there are no media streams yet
      if (media_streams_.size())
      {
         for (auto it = media_streams_.begin(); it != media_streams_.end(); it++)
         {
            if ((*it)->ip_address_src() != packet->internet_protocol()->ip_address_src()) continue;
            if ((*it)->ip_address_dst() != packet->internet_protocol()->ip_address_dst()) continue;
            if ((*it)->port_src() != packet->transport_layer()->port_src()) continue;
            if ((*it)->port_dst() != packet->transport_layer()->port_dst()) continue;
            return true;
         }
      }
     std::string port_src = packet->transport_layer()->port_src();
     std::string port_dst = packet->transport_layer()->port_dst();

      // TBD - Can a session have multiple audio and / or video ports?
      if (port_src == port_dst_audio_rtp_) return true;
      if (port_dst == port_dst_audio_rtp_) return true;
      if (port_src == port_dst_video_rtp_) return true;
      if (port_dst == port_dst_video_rtp_) return true;
      if (port_dst == port_dst_audio_rtcp_) return true;
      if (port_dst == port_dst_video_rtcp_) return true;
      return false;
   }

   if (packet->realtime_transport_control_protocol())
   {
      //Step though all the media streams and see if this packet belongs.
      //Handle case where there are no media streams yet
      if (media_streams_.size())
      {
         for (auto it = media_streams_.begin(); it != media_streams_.end(); it++)
         {
            if ((*it)->ip_address_dst() != packet->internet_protocol()->ip_address_src()) continue;
            if ((*it)->ip_address_src() != packet->internet_protocol()->ip_address_dst()) continue;
            if ((*it)->port_dst() != packet->transport_layer()->port_src()) continue;
            if ((*it)->port_src() != packet->transport_layer()->port_dst()) continue;
            return true;
         }
      }
      int port_src = stoi(packet->transport_layer()->port_src());
      int port_dst = stoi(packet->transport_layer()->port_dst());

      if (!port_dst_audio_rtp_.empty())
      {
         if (port_src == stoi(port_dst_audio_rtp_)) return true;
         if (port_dst == stoi(port_dst_audio_rtp_)) return true;
      }
      if (!port_dst_video_rtp_.empty())
      {
         if (port_src == stoi(port_dst_video_rtp_)) return true;
         if (port_dst == stoi(port_dst_video_rtp_)) return true;
      }
      if (!port_dst_audio_rtcp_.empty())
      {
         if (port_dst == stoi(port_dst_audio_rtcp_)) return true;
      }
      if (!port_dst_video_rtcp_.empty())
      {
         if (port_dst == stoi(port_dst_video_rtcp_)) return true;
      }
      if (!port_dst_audio_rtp_.empty())
      {
         if ((port_src - 1) == stoi(port_dst_audio_rtp_)) return true;
         if ((port_dst - 1) == stoi(port_dst_audio_rtp_)) return true;
      }
      if (!port_dst_video_rtp_.empty())
      {
         if ((port_src - 1) == stoi(port_dst_video_rtp_)) return true;
         if ((port_dst - 1) == stoi(port_dst_video_rtp_)) return true;
      }
      if (!port_dst_audio_rtcp_.empty())
      {
         if ((port_dst - 1) == stoi(port_dst_audio_rtcp_)) return true;
      }
      if (!port_dst_video_rtcp_.empty())
      {
         if ((port_dst - 1) == stoi(port_dst_video_rtcp_)) return true;
      }
      return false;
   }
   return false;
}

void session::insert_feedback(class std::shared_ptr<packet> packet)
{
   media_stream* stream = find_media_stream(packet);
   if (stream)
   {
      stream->set_rtcp_feedback(packet->realtime_transport_control_protocol()->rtcp());
   }
}

media_stream* session::find_media_stream(std::shared_ptr<packet> packet)
{
   //Find the media session item this packet belongs to.
   for (auto it = media_streams_.begin(); it != media_streams_.end(); it++)
   {
      if ((*it)->belongs_to(packet)) return (*it);
   }
   return NULL;
}

bool media_stream::belongs_to(std::shared_ptr<packet> packet)
{
   if (!packet->internet_protocol()) return false;
   if (!packet->transport_layer()) return false;

   if (packet->realtime_transport_protocol())
   {
      if (ip_address_src_ != packet->internet_protocol()->ip_address_src()) return false;
      if (ip_address_dst_ != packet->internet_protocol()->ip_address_dst()) return false;
      if (port_src_ != packet->transport_layer()->port_src()) return false;
      if (port_dst_ != packet->transport_layer()->port_dst()) return false;
      // Same SSRC stays on this stream even when the payload type changes
      // (RFC 2833, comfort noise). A different SSRC is matched separately,
      // and only when a capture scan showed a handover rather than a
      // concurrent simulcast layer.
      return ssrc_ == packet->realtime_transport_protocol()->ssrc();
   }
   else if (packet->realtime_transport_control_protocol() && media_extractor_video_)
   {
      if (ip_address_dst_ != packet->internet_protocol()->ip_address_src()) return false;
      if (ip_address_src_ != packet->internet_protocol()->ip_address_dst()) return false;
      int port_src = stoi(packet->transport_layer()->port_src());
      int port_dst = stoi(packet->transport_layer()->port_dst());
      if (!port_dst_.empty() && !port_src_.empty())
      {
         if (/*(port_src == stoi(port_dst_)) &&*/ (port_dst == stoi(port_src_))) return true;
         if (/*((port_src - 1) == stoi(port_dst_)) &&*/ ((port_dst - 1) == stoi(port_src_))) return true;
      }
      return false;
   }
   return false;
}

std::string media_stream::GetInfo()
{
  std::ostringstream info;
  std::string codec;

//   info << ", SSRC: " << ssrc_;
   info << ip_address_src_;
   info << ":" << port_src_;
   info << " -> ";
   info << ip_address_dst_;
   info << ":" << port_dst_;
   info << ", PLT: " << payload_type_;
   if (!codec.empty())
   {
      info << ", " << codec;
   }
   return info.str();
}

audio_compositor::audio_compositor(std::string& a_strFilename, int a_iNumChannels) :
     container_(NULL)
{
   container_ = new ContainerWAVWriter(a_strFilename, WAV_AUDIO_FORMAT_PCM, 16, 16000, a_iNumChannels);
}

audio_compositor::~audio_compositor()
{
   if (container_)
   {
      delete container_;
      container_ = NULL;
   }
}

session_manager::session_manager()
   : audio_compositor_(NULL)
{
  std::string l_strTemp;
   global_options_.GetCompositeFilename(l_strTemp);
   if (!l_strTemp.empty())
   {
      audio_compositor_ = new audio_compositor(l_strTemp, global_options_.GetCompositeNumChannels());
   }
   //avcodec_register_all();
}

session_manager::~session_manager()
{
   reset();
}

void session_manager::reset()
{
   for (auto it = sessions_.begin(); it != sessions_.end(); )
   {
      delete (*it);
      it = sessions_.erase(it);
   }
   if (audio_compositor_)
   {
      delete audio_compositor_;
      audio_compositor_ = NULL;
   }
   global_map_port_payload_type_codec_.clear();

   global_map_ip_address_filter_src_.clear();
   global_map_ip_address_filter_dst_.clear();
   //global_map_udp_port_filter_src_.clear();
   //global_map_udp_port_filter_dst_.clear();
   global_map_udp_port_filter_src_ = global_map_udp_port_filter_base_;
   global_map_udp_port_filter_dst_ = global_map_udp_port_filter_base_;
}

session* session_manager::find_session(std::shared_ptr<packet> packet)
{
   //See if this packet belongs to an existing session.
   for (auto it = sessions_.begin(); it != sessions_.end(); it++)
   {
      if ((*it)->belongs_to(packet)) return (*it);
   }
   return NULL;
}

session* session_manager::new_session(std::shared_ptr<packet> packet)
{
   class session* session = new class session(packet, output_path_);

   if (session)
   {
      if ((session->media_streams_size() > 0) || (session->has_sdp_info()))
      {
         sessions_.insert(sessions_.end(), session);
      }
      else
      {
         delete session;
         session = NULL;
      }
   }
   return session;
}

session* session_manager::new_session(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options)
{
   class session* session = new class session(packet, codec, options, output_path_);

   if (session)
   {
      session->set_ssrc_chains(&ssrc_chains_);
      if ((session->media_streams_size() > 0) || (session->has_sdp_info()))
      {
         sessions_.insert(sessions_.end(), session);
      }
      else
      {
         delete session;
         session = NULL;
      }
   }
   return session;
}

std::vector<std::string> session_manager::GetInfo()
{
  std::vector<std::string> info;

   for (auto it = sessions_.begin(); it != sessions_.end(); it++)
   {
      info.insert(info.end(), (*it)->GetInfo());
   }
   return info;
}

std::string session::GetInfo()
{
  std::ostringstream info;

   if (streams_reported_ == media_streams_.size()) return "";
#if 0
   if (!from_.empty() || !to_.empty() || !call_id_.empty())
   {
      info << "from: " << from_ << ", ";
      info << "to: " << to_ << ", ";
      info << "call id: " << call_id_;
   }
#endif
   if (media_streams_.size() > (size_t)streams_reported_)
   {
      //info << ip_address_src_ << " -> ";
      //info << ip_address_dst_;
      info << media_streams_[streams_reported_++]->GetInfo();
   }
   return info.str();
}

#if 0
void media_stream::tone_init(uint8_t event, uint16_t volume)
{
	WG_TONEPARM_t toneParm;
	int vol_in_qdb;

	
	if(volume > 36 )
		volume = 36;

	//volume = (-volume-3) * 4;
	//BL: PTR 29501 fix. Catherine changed wg_db2lin(), so we don't need do 3db adjustment anymore. 
	//Also the new function perform operations based on volume type "int", I need do the conversion here.
	vol_in_qdb = (-(int)(volume)) *4;

	toneParm.wavefunc	= 0;		// used only with wg_generate_tone()
	toneParm.toneOn		= 0;		// used only with wg_generate_tone()
	toneParm.toneOff	= 0;		// used only with wg_generate_tone()
	toneParm.segRepCnt	= 0;		// used only with wg_generate_tone()
	toneParm.cosFrqA	= wg_cos_omega(dtmf_digit_tbl[event].frequency1);
	toneParm.cosFrqB	= wg_cos_omega(dtmf_digit_tbl[event].frequency2);
	toneParm.ampA		= wg_db2lin(vol_in_qdb, WG_TLP0_ONYX);
	toneParm.ampB		= wg_db2lin(vol_in_qdb, WG_TLP0_ONYX);
/*
	//BL: this part code is for volume control 
	pRFC->gain = qdb2lin[volume];
*/
/*	qPrintf(("BL:event=%d, digit=%d, f1=%d, f2=%d, vol=%x\n",event,
		dtmf_digit_tbl[event].digit,
		dtmf_digit_tbl[event].frequency1,
		dtmf_digit_tbl[event].frequency2,
		volume));

	qPrintf(("BL: cosFA=%x, cosFB=%x \n",toneParm.cosFrqA, toneParm.cosFrqB ));
*/
	wg_init_tone_handle(&wgen_, &toneParm);
}

extern "C" void wg_generate_dual_tone(WG_HANDLE_t handle, Int16 *pOutput, int numSamp);

void media_stream::tone_generate_dual(short *buffer, int samples)
{
	wg_generate_dual_tone(&wgen_, buffer, samples);
}
#endif
