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

COpusObj::COpusObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
#if 0
   int i;
   int sample_rate = 48000; //Default is RTP clock rate opus/48000/2
   int channels = 2;        //Default is stereo opus/48000/2

   if (options_.count("maxplaybackrate")) sample_rate = stoi(options_["maxplaybackrate"]);
   if (options_.count("sprop-maxcapturerate")) sample_rate = stoi(options_["sprop-maxcapturerate"]);
   if (options_.count("stereo")) channels = 1 + stoi(options_["stereo"]);
   if (options_.count("sprop-stereo")) channels = 1 + stoi(options_["sprop-stereo"]);
#endif
}

void COpusObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  union {
    struct {
      uint8_t C : 2;
      uint8_t S : 1;
      uint8_t config : 5;
    } bits;
    uint8_t byte;
  } ToC;
  
  ToC.byte = payload[0];
  media_extractor::get_media(payload, payload_size, data, data_size);
}
