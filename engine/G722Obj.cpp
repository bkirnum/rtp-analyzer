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

#define G722_FRAME_ENCODED_SIZE 160
#define G722_FRAME_DECODED_SIZE 320

CG722Obj :: CG722Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
  frame_size_           = G722_FRAME_ENCODED_SIZE; //Number of bytes for a frame in the compressed stream.
  frame_rate_ = 10.0;
}

void CG722Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  media_extractor::get_media(payload, payload_size, data, data_size);
}
