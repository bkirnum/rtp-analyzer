#pragma once

#include <cstdlib>
#include <cstdio>
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <iomanip>
#include <map>
#include <list>
#include <vector>
#include <queue>
#include <set>
#include <condition_variable>
#include <future>
#include <algorithm>

#include "pcap.h"
#include "SessionObj.h"

struct codec_info {
  std::string codec;
  std::string payloadType;
  bool disable_source_address;
  bool disable_source_port;
  bool disable_dest_address;
  bool disable_dest_port;
  bool use_same_codec_for_same_plt;
};

class pcap_parser {
public:
  pcap_parser() {};
  ~pcap_parser() {};
  
  void parse(const std::string& filename);
  
  size_t packets_parsed() {
    return packets_parsed_;
  };

private:
  size_t packets_parsed_ = 0;
  
public:
  void codecs_initialize() {
    for_each(global_map_codec_media_type::begin(), global_map_codec_media_type::end(), [&](const auto& pair) {codecs_.emplace_back(pair.first);});
  };
  size_t codecs_size() {
    return codecs_.size();
  }
  const std::string& codec_at_index(size_t index) {
    return codecs_[index];
  }
private:
  std::vector<std::string> codecs_;
  
  codec_info codec_info_;
  void parse_codec_info(const std::string& address_src
                               , const std::string& port_src
                               , const std::string& address_dst
                               , const std::string& port_dst
                               , std::string& payload_type
                               , std::string& codec
                               , std::map <std::string, std::string>& options) {
    payload_type = codec_info_.payloadType;
    codec = codec_info_.codec;
    if (std::string::npos != codec.find("red")) {
      //     options["rfc2198_redundancy_level"] = dialog.rfc2198_redundancy_level_value_;
      //     options["sample_rate"] = dialog.sample_rate_value_;
    } else if (std::string::npos != codec.find("AMR")) {
      //     options["sample_rate"] = dialog.sample_rate_value_;
      //     if (dialog.amr_packing_mode_value_ == "Bandwidth Efficient")
      //     {
      //        options["octet-align"] = "0";
      //     }
      //     else
      //     {
      //        options["octet-align"] = "1";
      //     }
    } else if (std::string::npos != codec.find("opus")) {
      //     options["maxplaybackrate"] = dialog.sample_rate_value_;
      //     if (dialog.channels_value_ == "2") options["stereo"] = "1";
    } else if (std::string::npos != codec.find("EVS")) {
      //     options["sample_rate"] = dialog.sample_rate_value_;
      //     options["channels"] = dialog.channels_value_;
    } else if (std::string::npos != codec.find("telephone")) {
      //     options["sample_rate"] = dialog.sample_rate_value_;
      //     options["channels"] = dialog.channels_value_;
    } else if (std::string::npos != codec.find("speex")) {
      //     options["sample_rate"] = dialog.sample_rate_value_;
    }
    std::string media_type = global_map_codec_media_type::at(codec);
    global_map_port_payload_type_codec_[port_dst][std::string(payload_type)] = codec;
    if (options.size()) global_map_port_payload_type_options_[port_dst][std::string(payload_type)] = options;
    if (codec_info_.use_same_codec_for_same_plt) {
      global_map_payload_type_codec::insert(std::pair<std::string, std::string>(payload_type, codec));
    }
    if (codec_info_.disable_source_address) {
      //global_map_ip_address_filter_src[
    }
  }
public:
  void codec_info_callback(codec_info& codec_info) {
    codec_info_ = codec_info;
    condition_variable_codec_info_callback_.notify_one();
  };
private:
  std::condition_variable condition_variable_codec_info_callback_;
  std::mutex mutex_codec_info_callback_;
  static codec_info& codec_info();
  
  session_manager session_manager_;
  
  double get_time(const pcap_pkthdr* pcap_pkthdr);
  std::string get_date_time(const pcap_pkthdr* pcap_pkthdr);
  
public:
  void enable_media_generation() {global_options_.disable_media_generation = false;};
  void disable_media_generation() {global_options_.disable_media_generation = true;};
  void enable_csv_generation() {global_options_.disable_csv_generation = false;};
  void disable_csv_generation() {global_options_.disable_csv_generation = true;};
  void enable_packet_arrays() {global_options_.enable_packet_arrays = true;};
  void disable_packet_arrays() {global_options_.enable_packet_arrays = false;};
  
  global_map_payload_type_codec global_map_payload_type_codec_;
  global_map_media_type_payload_type_codec_base global_map_media_type_payload_type_codec_base_;
};
