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

CG723Obj::CG723Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_audio(packet, codec, options) {
  frame_size_ = 24; // G723_FRM_VOICE;
  frame_rate_ = 30.0;
#if 0
  g723Params.mode.encode    = 0;             // Decoder only
  g723Params.mode.vad       = G723_VADON;    // VAD parameter used in algorithm alloc
  g723Params.mode.hf        = 1;             // High Pass Filter enabled
  g723Params.mode.pf        = 1;             // Post-filter enabled (decode only)
#endif
}

#define VADFlag(p) ((*(char*)((p))&0x02)>>1)
#define LBRFlag(p) (*(char*)((p))&0x01)

void CG723Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  media_extractor::get_media(payload, payload_size, data, data_size);
}
