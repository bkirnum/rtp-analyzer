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

CSpeexObj::CSpeexObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
  int sample_rate = 16000; //Default is RTP clock rate speex/16000

  if (options_.count("sample_rate"))
    sample_rate = stoi(options_["sample_rate"]);
  sample_rate_      = sample_rate;

}

void CSpeexObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  media_extractor::get_media(payload, payload_size, data, data_size);
}
