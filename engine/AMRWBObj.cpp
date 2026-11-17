#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "MediaExtractors.h"

CAMRWBObj::CAMRWBObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
  //, pAMRWBSharedMem{ NULL, NULL, NULL, NULL }
  frame_rate_ = 20.0;

  if (options_.count("octet-align")) {
    octet_aligned_ = (options_["octet-align"] == "1");
  } else {
    octet_aligned_ = false;
  }

  rtp_sec_per_sample_ = (10.0/160.0/1000.0);
}

#define AMRWB_ERROR -1
#define AMRWB_SUCC  0

void CAMRWBObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  media_extractor::get_media(payload, payload_size, data, data_size);
}
