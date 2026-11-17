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

#include "bitstream.h"
#include "MediaExtractors.h"

CH261Obj::CH261Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options) {
  frame_size_           = 10;          /// NEED TO UPDATE THIS
  frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}

void CH261Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  data_size = 0;
}
