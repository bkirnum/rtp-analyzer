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

//From ilbc header files.
#define BLOCKL_20MS     160
#define BLOCKL_30MS     240
#define NO_OF_BYTES_20MS   38
#define NO_OF_BYTES_30MS   50

CiLBCObj::CiLBCObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
#if 0
  int mode = 0;

  if (options_.count("mode")) mode = stoi(options_["mode"]);
  if (mode == 30) {
    frame_rate_     = 30.0;
    frame_size_     = NO_OF_BYTES_30MS;
    params_.bitRate = ILBC_BITRATE_13300;
  } else {
    frame_rate_     = 20.0;
    frame_size_     = NO_OF_BYTES_20MS;
    params_.bitRate = ILBC_BITRATE_15200;
  }
#endif
}

//int CiLBCObj::GetRTPSamplesPerFrame()
//{
//   if (frame_size_ == NO_OF_BYTES_30MS)
//   {
//      return 240;
//   }
//   else
//   {
//      return 160;
//   }
//}

void CiLBCObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  media_extractor::get_media(payload, payload_size, data, data_size);
}
