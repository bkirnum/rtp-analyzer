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

CEVRCObj::CEVRCObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
  frame_rate_ = 10.0;
  frame_size_ = 80;
}

void CEVRCObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  if (!av_codec_context_ || !av_codec_parser_context_) {
    size_t l_uiDecodedSize = 0;

    l_uiDecodedSize = payload_size;
    data_size = l_uiDecodedSize;
  } else {
    media_extractor::get_media(payload, payload_size, data, data_size);
  }
}
