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

//////////////////////////////////////////////////////////////////////////////
//https://aomediacodec.github.io/av1-rtp-spec/
//https://datatracker.ietf.org/doc/html/draft-codec-agnostic-rtp-payload-format-00
//////////////////////////////////////////////////////////////////////////////
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |V=2|P|X|  CC   |M|     PT      |       sequence number         |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                           timestamp                           |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |           synchronization source(SSRC) identifier             |
//  +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//  |            contributing source(CSRC) identifiers              |
//  |                             ....                              |
//  +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//  |         0x100         |  0x0  |      extensions length        |
//  +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//  |       ID      |  hdr_length   |                               |
//  +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+                               |
//  |                                                               |
//  |          dependency descriptor(hdr_length #bytes)             |
//  |                                                               |
//  |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                               | Other rtp header extensions...|
//  +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//  | AV1 aggr hdr  |                                               |
//  +-+-+-+-+-+-+-+-+                                               |
//  |                                                               |
//  |                   Bytes 2..N of AV1 payload                   |
//  |                                                               |
//  |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                               :    OPTIONAL RTP padding       |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//////////////////////////////////////////////////////////////////////////////

//////////////////////////////////////////////////////////////////////////////
// Aggregation Header
// 
//   0 1 2 3 4 5 6 7
//  +-+-+-+-+-+-+-+-+
//  |Z|Y| W |N|-|-|-|
//  +-+-+-+-+-+-+-+-+
//  
// Payload Structure
// 
// The following figure shows an example payload where the length field is 
//  shown as taking two bytes for the first and second OBU elements and 
//  one byte for the last (N) OBU element.
// 
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |Z|Y|0 0|N|-|-|-|  OBU element 1 size(leb128)   |               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               |
//  :                                                               :
//  :                      OBU element 1 data                       :
//  :                                                               :
//  |                                                               |
//  |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                               |  OBU element 2 size (leb128)  |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  :                                                               :
//  :                       OBU element 2 data                      :
//  :                                                               :
//  |                                                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  :                                                               :
//  :                              ...                              :
//  :                                                               :
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |OBU e... N size|                                               |
//  +-+-+-+-+-+-+-+-+       OBU element N data      +-+-+-+-+-+-+-+-+
//  |                                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// 
// The following figure shows an example payload containing two OBU elements
//  where the last OBU element omits the length field (and the W field is
//  set to 2).
// 
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |Z|Y|1 0|N|-|-|-|  OBU element 1 size (leb128)  |               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               |
//  |                                                               |
//  :                                                               :
//  :                      OBU element 1 data                       :
//  :                                                               :
//  |                                                               |
//  |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                               |                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
//  |                                                               |
//  :                                                               :
//  :                      OBU element 2 data                       :
//  :                                                               :
//  |                                                               |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//////////////////////////////////////////////////////////////////////////////

typedef struct aggregation_header_t {
   uint8_t RFU:3;       //
   uint8_t N: 1;        // 
   uint8_t W: 2;        // 
   uint8_t Y: 1;        // 
   uint8_t Z: 1;        // 
} aggregation_header_t;

typedef struct dependency_descriptor_t {
   uint8_t Z:1;           //
} dependency_descriptor_t;

av1obj::av1obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options)
   , width_(0)
   , height_(0)
   , horiz_scale(0)
   , vert_scale(0) {
   frame_size_              = 10;      /// NEED TO UPDATE THIS
   frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}

void av1obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
   size_t frame_offset = 0;
   int bit = 0;
   int size = 0;
   unsigned temp = 0;
   dependency_descriptor_t descriptor = {0};

  std::stringstream ss;
  size_t size_descriptor = 0;
  size_t size_header = 0;
  size_t size_payload = 0;
  packet_is_part_of_key_frame_ = false;
  frames_in_packet_ = 0;
  data_size = 0;

  if (nullptr == payload || 0 == payload_size) {
    return;
  }

  if (packet_number_ == 0) {
    ss << "//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////\n";
    ss << "// Compliant with the following drafts.\n";
    ss << "//  https://aomediacodec.github.io/av1-rtp-spec/\n";
    ss << "//  https://datatracker.ietf.org/doc/html/draft-codec-agnostic-rtp-payload-format-00\n";
    ss << "//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////\n\n";
  }

  bitstream bitstream(payload, payload_size);

  ///////////////////////////////////////////////////////////////////////////////////
  // Read the required part of the AV1 payload descriptor (Not part of AV1 frame)
  ///////////////////////////////////////////////////////////////////////////////////
  if (bitstream.get_bits(1, temp)) descriptor.Z = temp; else return;
  packet_number_++;
  ss << "// clang-format off\n";
  ss << "static uint8_t rtp_av1_p" << packet_number_ << "f" << frame_number_ << "[] = {\n";
  ss << "  // AV1 payload descriptor\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.Z), 7, 1) << " = Z bit: .\n";

  frame_offset = (bit >> 3);

  // Log descriptor bytes
  size_descriptor = frame_offset;
  ss << get_bytes(payload, 0, size_descriptor);
  if (frame_offset < payload_size) ss << ",";
  ss << "\n";

  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
  // This is where the AV1 frame (or fragmented portion of) starts.  Skip past the above when writing to file, etc.
  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
  //
  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
  {
    unsigned frame_marker;
    unsigned profile_low_bit;
    unsigned profile_high_bit;
    unsigned profile;
    unsigned reserved_zero;
    unsigned show_existing_frame;
    unsigned frame_to_show_map_idx;
    unsigned header_size_in_bytes;
    unsigned refresh_frame_flags;
    unsigned loop_filter_level;
    unsigned last_frame_type;
    unsigned frame_type;
    unsigned show_frame;
    unsigned error_resilient_mode;

    unsigned frame_width;
    unsigned frame_height;
    unsigned render_width;
    unsigned render_height;

    ss << "  // AV1 frame header\n";
    int bitpos = 0;

    size_header = ((bit + 7) >> 3) - size_descriptor;
    ss << get_bytes(payload, size_descriptor, size_header);
    if ((size_descriptor + size_header) < payload_size) ss << ",";
    ss << "\n";
  }
  ss << "  // AV1 frame body\n";
  ss << "  // clang-format on\n";
  ss << get_bytes(payload, size_descriptor + size_header, payload_size - size_descriptor - size_header);
  ss << "};\n\n";
  packet_bytes_ = ss.str();

  if (nullptr != data && frame_offset < payload_size) {
    memcpy(data, payload + frame_offset, payload_size - frame_offset);
    data_size = payload_size - frame_offset;
  }
}
