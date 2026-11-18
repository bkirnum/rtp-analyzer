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
#include "g711_tables.hpp"

CG711Obj::CG711Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
  frame_rate_ = 10.0;
  frame_size_ = 80;
}

void CG711Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  int16_t* linear = reinterpret_cast<int16_t*>(data);
  if (!av_codec_context_ || !av_codec_parser_context_) {
    if (codec_ == "PCMU/8000") {
      //ippsMuLawToLin_8u16s(payload, (short*)data, payload_size);
      for (auto i = 0; i < payload_size; i++) {
        linear[i] = g711_ulaw_to_linear[payload[i]];
      }
    } else {
      //ippsALawToLin_8u16s(payload, (short*)data, payload_size);
      for (auto i = 0; i < payload_size; i++) {
        linear[i] = g711_alaw_to_linear[payload[i]];
      }
    }
    data_size = payload_size * sizeof(int16_t);
  } else {
    media_extractor::get_media(payload, payload_size, data, data_size);
  }
}
