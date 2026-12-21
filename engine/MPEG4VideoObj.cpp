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

CMPEG4VideoObj::CMPEG4VideoObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options) {
  frame_size_           = 10;          /// NEED TO UPDATE THIS
  frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}

void CMPEG4VideoObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size)
{
  unsigned l_uiDecodedSize = 0;
  packet_is_part_of_key_frame_ = false;
  frames_in_packet_ = 0;
  data_size = 0;

  if (nullptr == payload || 0 == payload_size) {
    return;
  }

#if 0
  if (NULL != m_pFileMedia)
#endif
  {
    for (int i=0; i<((int)payload_size-4); i++) {
      if ((payload[i+0] == 0x00) && (payload[i+1] == 0x00) && (payload[i+2] == 0x01)) {
        //is it a vop_start_code?
        if (payload[i+3] == 0xB6) {
           frames_in_packet_++;
           // Get coding type I = 0, P=1, B=2, S=3
           packet_is_part_of_key_frame_ = ((payload[i+4] & 0x03) == 0);
        }
        //is it a vol_start_code?
        else if ((payload[i+3] >= 0x20) && (payload[i+3] <= 0x2F)) {
           packet_is_part_of_key_frame_ = true;
        }
        i+=4;
      }
    }
#if 0
    fwrite(payload, payload_size, 1, m_pFileMedia);
#else
    if (nullptr != data) {
      memcpy(data, payload, payload_size);
      l_uiDecodedSize = payload_size;
    }
#endif
  }
  data_size = l_uiDecodedSize;
}
