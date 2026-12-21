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
//////////////////////////////////////////////////////////////////////////////
//      0                   1                   2                   3
//      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |V=2|P|X|  CC   |M|     PT      |       sequence number         |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |                           timestamp                           |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |           synchronization source (SSRC) identifier            |
//     +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//     |            contributing source (CSRC) identifiers             |
//     |                             ....                              |
//     +=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+=+
//     |            VP9 payload descriptor (integer #bytes)            |
//     :                                                               :
//     |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |                               : VP9 pyld hdr  |               |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               |
//     |                                                               |
//     +                                                               |
//     :                   Bytes 2..N of VP9 payload                   :
//     |                                                               |
//     |                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//     |                               :    OPTIONAL RTP padding       |
//     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//////////////////////////////////////////////////////////////////////////////


////////////////////////////////////////////
//From libvpx blockd.h
typedef enum {
    KEY_FRAME = 0,
    INTER_FRAME = 1
} FRAME_TYPE;

typedef enum {
     CS_UNKNOWN
   , CS_BT_601
   , CS_BT_709
   , CS_SMPTE_170
   , CS_SMPTE_240
   , CS_BT_2020
   , CS_RESERVED
   , CS_RGB
} color_space;

//From libvpx vp9_common.h
#define VP9_SYNC_CODE_0 0x49
#define VP9_SYNC_CODE_1 0x83
#define VP9_SYNC_CODE_2 0x42

#define VP9_FRAME_MARKER 0x2
////////////////////////////////////////////

//////////////////////////////////////////////////////////////////////////////
// Flexible mode
//         0 1 2 3 4 5 6 7
//        +-+-+-+-+-+-+-+-+
//        |I|P|L|F|B|E|V|Z| (REQUIRED)
//        +-+-+-+-+-+-+-+-+
//   I:   |M| PICTURE ID  | (RECOMMENDED)
//        +-+-+-+-+-+-+-+-+
//   M:   | EXTENDED PID  | (RECOMMENDED)
//        +-+-+-+-+-+-+-+-+
//   L:   | TID |U|  S  |D| (CONDITIONALLY RECOMMENDED)
//        +-+-+-+-+-+-+-+-+                             -\
//   P,F: | P_DIFF      |N| (CONDITIONALLY RECOMMENDED)  . - up to 3 times
//        +-+-+-+-+-+-+-+-+                             -/
//   V:   | SS            |
//        | ..            |
//        +-+-+-+-+-+-+-+-+
//////////////////////////////////////////////////////////////////////////////

typedef struct ReferenceIndices {
  // P,F:
  uint8_t N:1;             // 1 if there is additional P_DIFF following the current P_DIFF.
  uint8_t P_DIFF:7;        // The reference index specified as the relative PID from the current frame.
} t_ReferenceIndices;

typedef struct FlexibleMode {
  // L:
  uint8_t D:1;             // Inter-layer dependency used.
  uint8_t SID:3;           // Spacial layer ID of current frame.
  uint8_t U:1;             // Switching up point.
  uint8_t TID:3;           // Temporal layer ID of current frame.
  t_ReferenceIndices ReferenceIndices[3];  //Up to 3 times
} t_FlexibleMode;

//////////////////////////////////////////////////////////////////////////////
// Non-flexible mode
//         0 1 2 3 4 5 6 7
//        +-+-+-+-+-+-+-+-+
//        |I|P|L|F|B|E|V|Z| (REQUIRED)
//        +-+-+-+-+-+-+-+-+
//   I:   |M| PICTURE ID  | (RECOMMENDED)
//        +-+-+-+-+-+-+-+-+
//   M:   | EXTENDED PID  | (RECOMMENDED)
//        +-+-+-+-+-+-+-+-+
//   L:   | TID |U|  S  |D| (CONDITIONALLY RECOMMENDED)
//        +-+-+-+-+-+-+-+-+
//        |   TL0PICIDX   | (CONDITIONALLY REQUIRED)
//        +-+-+-+-+-+-+-+-+
//   V:   | SS            |
//        | ..            |
//        +-+-+-+-+-+-+-+-+
//////////////////////////////////////////////////////////////////////////////

typedef struct NonFlexibleMode {
  // L:
  uint8_t D : 1;             // Inter-layer dependency used.
  uint8_t SID : 3;           // Spacial layer ID of current frame.
  uint8_t U : 1;             // Switching up point.
  uint8_t TID : 3;           // Temporal layer ID of current frame.
  uint8_t TL0PICIDX;         // Temporal layer 0 index.
} t_NonFlexibleMode;

//////////////////////////////////////////////////////////////////////////////
//        +-+-+-+-+-+-+-+-+
//   V:   | N_S |Y|G|-|-|-|
//        +-+-+-+-+-+-+-+-+              -\
//   Y:   |     WIDTH     | (OPTIONAL)    .
//        +               +               .
//        |               | (OPTIONAL)    .
//        +-+-+-+-+-+-+-+-+               . - N_S + 1 times
//        |     HEIGHT    | (OPTIONAL)    .
//        +               +               .
//        |               | (OPTIONAL)    .
//        +-+-+-+-+-+-+-+-+              -/
//   G:   |      N_G      | (OPTIONAL)
//        +-+-+-+-+-+-+-+-+                            -\
//   N_G: | TID |U| R |-|-| (OPTIONAL)                 .
//        +-+-+-+-+-+-+-+-+              -\            . - N_G + 1 times
//        |    P_DIFF     | (OPTIONAL)    . - R times  .
//        +-+-+-+-+-+-+-+-+              -/            -/
//////////////////////////////////////////////////////////////////////////////

#define SPACIAL_LAYER_MAX 8
#define TEMPORAL_LAYER_MAX 15
typedef struct ScalabilityStructure {
  // V:
  uint8_t    RFU : 3;      // Reserved
  uint8_t    G : 1;        // PG description present.
  uint8_t    Y : 1;        // Each spatial layer's frame resolution present.
  uint8_t    N_S : 3;      // N_S + 1 indicates the number of spatial layers present in the VP9 stream.
  // Y: N_S + 1 times (Maximum of 8)
  struct {
    uint16_t   WIDTH;
    uint16_t   HEIGHT;
  } SpacialLayer[SPACIAL_LAYER_MAX];
  uint8_t    N_G;          // N_G indicates the number of pictures in a Picture Group (PG).
  // N_G: N_G times
  struct {
    uint8_t    RFU:2;      // Reserved for future use.
    uint8_t    R:2;        // Number of reference indices.
    uint8_t    U:1;        // Switch up point.
    uint8_t    TID:3;      // Temporal layer ID.
    uint8_t    P_DIFF[3];  // Reference indices - R times.
  } TemporalLayer[TEMPORAL_LAYER_MAX];
} t_ScalabilityStructure;

typedef struct PayloadDescriptor {
  uint8_t  Z:1;           // Not a reference frame for upper spatial layers.
  uint8_t  V:1;           // Scalability structure (SS) data present.
  uint8_t  E:1;           // End of a frame.
  uint8_t  B:1;           // Start of a frame.
  uint8_t  F:1;           // Flexible mode.
  uint8_t  L:1;           // Layer indices present.
  uint8_t  P:1;           // Inter-picture predicted frame.
  uint8_t  I:1;           // Picture ID (PID) present.
  // I,M:
  uint8_t PICTURE_ID:7;  // 8 or 16 bit Picture ID (including M bit)
  uint8_t M:1;           // Extension flag.
  uint8_t EXTENDED_PID;  // 16 bit Picture ID (including M bit)
  // L:
  union {
    t_FlexibleMode       FlexibleMode;
    t_NonFlexibleMode    NonFlexibleMode;
  } LayerIndices;
  // V:
  t_ScalabilityStructure  SS;
} t_PayloadDescriptor;

CVP9Obj::CVP9Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options)
   , width_(0)
   , height_(0)
   , horiz_scale(0)
   , vert_scale(0) {
  frame_size_ = 10;      /// NEED TO UPDATE THIS
  frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}

void CVP9Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  size_t frame_offset = 0;
  unsigned temp = 0;
  t_PayloadDescriptor descriptor = {0};

  std::stringstream ss;
  size_t size_descriptor = 0;
  size_t size_header = 0;
  packet_is_part_of_key_frame_ = false;
  frames_in_packet_ = 0;

  data_size = 0;

  if (nullptr == payload || 0 == payload_size) {
    return;
  }

  if (packet_number_ == 0) {
    ss << "//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////\n";
    ss << "// Compliant with the following drafts.\n";
    ss << "// https://datatracker.ietf.org/doc/html/draft-ietf-payload-vp9-16\n";
    ss << "// https://storage.googleapis.com/downloads.webmproject.org/docs/vp9/vp9-bitstream-specification-v0.6-20160331-draft.pdf\n";
    ss << "//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////\n\n";
  }

  bitstream bitstream(payload, payload_size);

  ///////////////////////////////////////////////////////////////////////////////////
  // Read the required part of the VP9 payload descriptor (Not part of VP9 frame)
  ///////////////////////////////////////////////////////////////////////////////////
  if (bitstream.get_bits(1, temp)) descriptor.I = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.P = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.L = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.F = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.B = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.E = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.V = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.Z = temp; else return;
  packet_number_++;
  if (descriptor.B == 1) frame_number_++;
  ss << "// clang-format off\n";
  ss << "static uint8_t rtp_vp9_p" << packet_number_ << "f" << frame_number_ << "[] = {\n";
  ss << "  // VP9 payload descriptor\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.I), 0, 1) << " = I bit: Picture ID (PID) present.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.P), 1, 1) << " = P bit: Inter-picture predicted frame.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.L), 2, 1) << " = L bit: Layer indices present.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.F), 3, 1) << " = F bit: Flexible mode.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.B), 4, 1) << " = B bit: Start of a frame.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.E), 5, 1) << " = E bit: End of a frame.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.V), 6, 1) << " = V bit: Scalability structure (SS) data present.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.Z), 7, 1) << " = Z bit: Not a reference frame for upper spatial layers.\n";

  if (descriptor.I) {
    unsigned picture_id = 0;

    // Read the optional picture ID bit field
    if (bitstream.get_bits(1, temp)) descriptor.M = temp; else return;
    if (bitstream.get_bits(7, temp)) descriptor.PICTURE_ID = temp; else return;
    picture_id = static_cast<unsigned>(descriptor.PICTURE_ID);
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.M), 0, 1) << " = M bit: Extension flag.\n";
    if (!descriptor.M) {
      ss << "  //   " << get_bits(picture_id, 1, 7) << "= Picture ID (PID) " << picture_id << ".\n";
    } else {
      unsigned extended_pid;
      // Read the optional picture ID least significant 8 bits
      if (bitstream.get_bits(8, temp)) descriptor.EXTENDED_PID = temp; else return;
      extended_pid = static_cast<unsigned>(descriptor.EXTENDED_PID);
      ss << "  //   " << get_bits(picture_id, 1, 7) << " = Picture ID (PID) ((" << picture_id << " << 8) + " << extended_pid << ") = " << ((picture_id << 8) + extended_pid) << ".\n";
      ss << "  //   " << get_bits(extended_pid, 0, 8) << " = Extended Picture ID (EPID) " << extended_pid << ".\n";
    }
  }
  if (descriptor.L) {
    unsigned tid = 0;
    unsigned u = 0;
    unsigned sid = 0;
    unsigned d = 0;
    if (descriptor.F) {
      if (bitstream.get_bits(3, temp)) descriptor.LayerIndices.FlexibleMode.TID = temp; else return;
      if (bitstream.get_bits(1, temp)) descriptor.LayerIndices.FlexibleMode.U = temp; else return;
      if (bitstream.get_bits(3, temp)) descriptor.LayerIndices.FlexibleMode.SID = temp; else return;
      if (bitstream.get_bits(1, temp)) descriptor.LayerIndices.FlexibleMode.D = temp; else return;
      tid = static_cast<unsigned>(descriptor.LayerIndices.FlexibleMode.TID);
      u = static_cast<unsigned>(descriptor.LayerIndices.FlexibleMode.U);
      sid = static_cast<unsigned>(descriptor.LayerIndices.FlexibleMode.SID);
      d = static_cast<unsigned>(descriptor.LayerIndices.FlexibleMode.D);
      ss << "  // Layer indices present - Flexible Mode.\n";
      ss << "  //   "
        << get_bits(tid, 0, 3) << " = TID: " << tid << " The temporal layer ID of current frame.\n";
      ss << "  //   " << get_bits(u, 3, 1) << " = U bit: Switching up point.\n";
      ss << "  //   " << get_bits(sid, 4, 3) << " = SID: " << sid << " The spatial layer ID of current frame.\n";
      ss << "  //   " << get_bits(d, 7, 1) << " = D bit: Inter-layer dependency used.\n";
      if (descriptor.P) {
        int i = 0;
        ss << "  // Reference indices.\n";
        do {
          // Read the optional reference indices.
          unsigned pdiff = 0;
          if (bitstream.get_bits(7, temp)) descriptor.LayerIndices.FlexibleMode.ReferenceIndices[i].P_DIFF = temp; else return;
          if (bitstream.get_bits(1, temp)) descriptor.LayerIndices.FlexibleMode.ReferenceIndices[i].N = temp; else return;
          pdiff = static_cast<unsigned>(descriptor.LayerIndices.FlexibleMode.ReferenceIndices[i].P_DIFF);
          ss << "  //   " << get_bits(pdiff, 0, 7) << " = PDIFF: " << pdiff << " The reference index specified as the relative PID from the current picture.\n";
          ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.LayerIndices.FlexibleMode.ReferenceIndices[i].N), 7, 1) << " = N bit:\n";
        } while (descriptor.LayerIndices.FlexibleMode.ReferenceIndices[i].N && (++i < 3));
      }
    } else {
      unsigned tl0picidx = 0;
      if (bitstream.get_bits(3, temp)) descriptor.LayerIndices.NonFlexibleMode.TID = temp; else return;
      if (bitstream.get_bits(1, temp)) descriptor.LayerIndices.NonFlexibleMode.U = temp; else return;
      if (bitstream.get_bits(3, temp)) descriptor.LayerIndices.NonFlexibleMode.SID = temp; else return;
      if (bitstream.get_bits(1, temp)) descriptor.LayerIndices.NonFlexibleMode.D = temp; else return;
      if (bitstream.get_bits(8, temp)) descriptor.LayerIndices.NonFlexibleMode.TL0PICIDX = temp; else return;
      tid = static_cast<unsigned>(descriptor.LayerIndices.NonFlexibleMode.TID);
      u = static_cast<unsigned>(descriptor.LayerIndices.NonFlexibleMode.U);
      sid = static_cast<unsigned>(descriptor.LayerIndices.NonFlexibleMode.SID);
      d = static_cast<unsigned>(descriptor.LayerIndices.NonFlexibleMode.D);
      tl0picidx = static_cast<unsigned>(descriptor.LayerIndices.NonFlexibleMode.TL0PICIDX);
      ss << "  // Layer indices present - Non-flexible Mode.\n";
      ss << "  //   " << get_bits(tid, 0, 3) << " = TID: " << tid << " The temporal layer ID of current frame.\n";
      ss << "  //   " << get_bits(u, 3, 1) << " = U bit: Switching up point.\n";
      ss << "  //   " << get_bits(sid, 4, 3) << " = SID: " << sid << " The spatial layer ID of current frame.\n";
      ss << "  //   " << get_bits(d, 7, 1) << " = D bit: Inter-layer dependency used.\n";
      ss << "  //   " << get_bits(tl0picidx, 0, 8) << " = TL0PICIDX: " << tl0picidx << " Temporal layer zero index.\n";
    }
  }
  //Scalability Structure (optional)
  if (descriptor.V) {
    if (bitstream.get_bits(3, temp)) descriptor.SS.N_S = (temp > SPACIAL_LAYER_MAX ? SPACIAL_LAYER_MAX: temp); else return;
    if (bitstream.get_bits(1, temp)) descriptor.SS.Y = temp; else return;
    if (bitstream.get_bits(1, temp)) descriptor.SS.G = temp; else return;
    if (bitstream.get_bits(3, temp)) descriptor.SS.RFU = temp; else return;
    unsigned n_s = static_cast<unsigned>(descriptor.SS.N_S);
    unsigned rfu = static_cast<unsigned>(descriptor.SS.RFU);
    ss << "  // Scalability Structure\n";
    ss << "  //   "
       << get_bits(n_s, 0, 3) << " = N_S: " << n_s << " + 1 indicates the number of spatial layers present in the stream.\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.SS.Y), 3, 1) << " = Y bit: Each spatial layer's frame resolution present.\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.SS.G), 4, 1) << " = G bit: PG description present flag.\n";
    ss << "  //   " << get_bits(rfu, 5, 3) << " = RFU: " << rfu << "\n";
    if (descriptor.SS.Y) {
       ss << "  // Each spatial layer's frame resolution.\n";
       for (int i=0; i<=descriptor.SS.N_S; i++) {
          if (bitstream.get_bits(16, temp)) descriptor.SS.SpacialLayer[i].WIDTH = temp; else return;
          if (bitstream.get_bits(16, temp)) descriptor.SS.SpacialLayer[i].HEIGHT = temp; else return;
          unsigned width = static_cast<unsigned>(descriptor.SS.SpacialLayer[i].WIDTH);
          unsigned height = static_cast<unsigned>(descriptor.SS.SpacialLayer[i].HEIGHT);
          ss << "  //   " << get_bits(width >> 8, 0, 8) << "\n";
          ss << "  //   " << get_bits(width, 0, 8) << " = WIDTH: " << width << "\n";
          ss << "  //   " << get_bits(height >> 8, 0, 8) << "\n";
          ss << "  //   " << get_bits(height, 0, 8) << " = HEIGHT: " << height << "\n";
       }
    }
    if (descriptor.SS.G) {
      if (bitstream.get_bits(8, temp)) descriptor.SS.N_G = (temp > TEMPORAL_LAYER_MAX ? TEMPORAL_LAYER_MAX : temp); else return;
      unsigned n_g = static_cast<unsigned>(descriptor.SS.N_G);
      ss << "  //   " << get_bits(n_g, 0, 8) << " = N_G: " << n_g << " pictures in a Picture Group (PG).\n";
    }
    for (int i=0; i<descriptor.SS.N_G; i++) {
      // Read the optional temporal layer.
      if (bitstream.get_bits(3, temp)) descriptor.SS.TemporalLayer[i].TID = temp; else return;
      if (bitstream.get_bits(1, temp)) descriptor.SS.TemporalLayer[i].U = temp; else return;
      if (bitstream.get_bits(2, temp)) descriptor.SS.TemporalLayer[i].R = temp; else return;
      if (bitstream.get_bits(2, temp)) descriptor.SS.TemporalLayer[i].RFU = temp; else return;
      unsigned tid = static_cast<unsigned>(descriptor.SS.TemporalLayer[i].TID);
      unsigned r = static_cast<unsigned>(descriptor.SS.TemporalLayer[i].R);
      unsigned rfu = static_cast<unsigned>(descriptor.SS.TemporalLayer[i].RFU);
      ss << "  //   " << get_bits(tid, 0, 3) << " = TID: " << tid << " picture's temporal layer ID.\n";
      ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.SS.TemporalLayer[i].U), 3, 1) << " = U bit: Switch up point.\n";
      ss << "  //   " << get_bits(r, 4, 2) << " = R: " << r << " reference indices.\n";
      ss << "  //   " << get_bits(rfu, 6, 2) << " = RFU: " << rfu << "\n";
      for (int j=0; j<r; j++) {
        // Read the optional P_DIFF(s).
        if (bitstream.get_bits(8, temp)) descriptor.SS.TemporalLayer[i].P_DIFF[j] = temp; else return;
        unsigned p_diff = static_cast<unsigned>(descriptor.SS.TemporalLayer[i].P_DIFF[j]);
        ss << "  //   " << get_bits(p_diff, 0, 8) << " = P_DIFF: " << p_diff << " reference index.\n";
      }
    }
  }

  frame_offset = ((bitstream.offset() + 7) >> 3);

  // Log descriptor bytes
  size_descriptor = frame_offset;
  ss << get_bytes(payload, 0, size_descriptor);
  if (frame_offset < payload_size) ss << ",";
  ss << "\n";

  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
  // This is where the VP9 frame (or fragmented portion of) starts.  Skip past the above when writing to file, etc.
  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
  //https://storage.googleapis.com/downloads.webmproject.org/docs/vp9/vp9-bitstream-specification-v0.6-20160331-draft.pdf
  //////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
  if (descriptor.B == 1) {  //Start of a frame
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
    unsigned frame_type;
    unsigned show_frame;
    unsigned error_resilient_mode;

    unsigned frame_width;
    unsigned frame_height;
    unsigned render_width;
    unsigned render_height;

    ss << "  // VP9 frame header\n";
    size_t size = 0;
    int bitpos = 0;
    //Read uncompressed header
    if (bitstream.get_bits(size = 2, temp)) frame_marker = temp; else return;
    ss << "  //   " << get_bits(frame_marker, (bitpos % 8), size) << " = Frame marker: " << frame_marker << "\n"; bitpos += size;

    if (bitstream.get_bits(size = 1, temp)) profile_low_bit = temp; else return;
    ss << "  //   " << get_bits(profile_low_bit, (bitpos % 8), size) << " = Profile low bit \n"; bitpos += size;

    if (bitstream.get_bits(size = 1, temp)) profile_high_bit = temp; else return;
    ss << "  //   " << get_bits(profile_high_bit, (bitpos % 8), size) << " = Profile high bit\n"; bitpos += size;
    profile = (profile_high_bit << 1) + profile_low_bit;
    if (profile == 3)
    {
      if (bitstream.get_bits(size = 1, temp)) reserved_zero = temp; else return;
      ss << "  //   " << get_bits(reserved_zero, (bitpos % 8), size) << " = Reserved\n"; bitpos += size;
    }
    if (bitstream.get_bits(size = 1, temp)) show_existing_frame = temp; else return;
    ss << "  //   " << get_bits(show_existing_frame, (bitpos % 8), size) << " = Show existing frame\n"; bitpos += size;
    if (show_existing_frame == 1)
    {
      if (bitstream.get_bits(size = 3, temp)) frame_to_show_map_idx = temp; else return;
      ss << "  //   " << get_bits(frame_to_show_map_idx, (bitpos % 8), size) << " = Frame to show map idx: " << frame_to_show_map_idx << "\n"; bitpos += size;
      header_size_in_bytes = 0;
      refresh_frame_flags = 0;
      loop_filter_level = 0;
    }
    if (bitstream.get_bits(size = 1, temp)) frame_type = temp; else return;
    ss << "  //   " << get_bits(frame_type, (bitpos % 8), size) << " = Frame type: " << (frame_type == KEY_FRAME ? "KeyFrame" : "InterFrame") << "\n"; bitpos += size;
    if (bitstream.get_bits(size = 1, temp)) show_frame = temp; else return;
    ss << "  //   " << get_bits(show_frame, (bitpos % 8), size) << " = Show frame\n"; bitpos += size;
    if (bitstream.get_bits(size = 1, temp)) error_resilient_mode = temp; else return;
    ss << "  //   " << get_bits(error_resilient_mode, (bitpos % 8), size) << " = Error resilient mode\n"; bitpos += size;
    if (frame_type == KEY_FRAME) {
      packet_is_part_of_key_frame_ = true;
      //frame_sync_code()
      {
        uint8_t frame_sync_byte_0;
        uint8_t frame_sync_byte_1;
        uint8_t frame_sync_byte_2;
        
        if (bitstream.get_bits(size = 8, temp)) frame_sync_byte_0 = temp; else return;
        ss << "  //   " << get_bits(frame_sync_byte_0, (bitpos % 8), size) << " = frame_sync_byte_0" << "\n"; bitpos += size;
        if (bitstream.get_bits(size = 8, temp)) frame_sync_byte_1 = temp; else return;
        ss << "  //   " << get_bits(frame_sync_byte_1, (bitpos % 8), size) << " = frame_sync_byte_1" << "\n"; bitpos += size;
        if (bitstream.get_bits(size = 8, temp)) frame_sync_byte_2 = temp; else return;
        ss << "  //   " << get_bits(frame_sync_byte_2, (bitpos % 8), size) << " = frame_sync_byte_2" << "\n"; bitpos += size;
      }
      //color_config()
      {
        unsigned ten_or_twelve_bit;
        unsigned color_space;
        unsigned color_range;
        unsigned subsampling_x;
        unsigned subsampling_y;
        unsigned reserved_zero;
        unsigned bit_depth;
        
        if (profile >= 2) {
          if (bitstream.get_bits(size = 1, temp)) ten_or_twelve_bit = temp; else return;
          ss << "  //   " << get_bits(ten_or_twelve_bit, (bitpos % 8), size) << " = Ten or twelve bit\n"; bitpos += size;
          bit_depth = ten_or_twelve_bit ? 12 : 10;
        } else {
          bit_depth = 8;
        }
        if (bitstream.get_bits(size = 3, temp)) color_space = temp; else return;
        ss << "  //   " << get_bits(color_space, (bitpos % 8), size) << " = Color space: " << color_space << "\n"; bitpos += size;
        if (color_space != CS_RGB) {
          if (bitstream.get_bits(size = 1, temp)) color_range = temp; else return;
          ss << "  //   " << get_bits(color_range, (bitpos % 8), size) << " = Color range\n"; bitpos += size;
          if ((profile == 1) || (profile == 3)) {
            if (bitstream.get_bits(size = 1, temp)) subsampling_x = temp; else return;
            ss << "  //   " << get_bits(subsampling_x, (bitpos % 8), size) << " = Subsampling x\n"; bitpos += size;
            if (bitstream.get_bits(size = 1, temp)) subsampling_y = temp; else return;
            ss << "  //   " << get_bits(subsampling_y, (bitpos % 8), size) << " = Subsampling y\n"; bitpos += size;
            if (bitstream.get_bits(size = 1, temp)) reserved_zero = temp; else return;
            ss << "  //   " << get_bits(reserved_zero, (bitpos % 8), size) << " = Reserved zero\n"; bitpos += size;
          } else {
            subsampling_x = 1;
            subsampling_y = 1;
          }
        } else {
          color_range = 1;
          if ((profile == 1) || (profile == 3)) {
            subsampling_x = 0;
            subsampling_y = 0;
            if (bitstream.get_bits(size = 1, temp)) reserved_zero = temp; else return;
            ss << "  //   " << get_bits(reserved_zero, (bitpos % 8), size) << " = Reserved zero\n"; bitpos += size;
          }
        }
      }
      //frame_size()
      {
        unsigned frame_width_minus_1;
        unsigned frame_height_minus_1;
        
        if (bitstream.get_bits(size = 16, temp)) frame_width_minus_1 = temp; else return;
        frame_width = frame_width_minus_1 + 1;
        // Not necessarily aligned on a byte boundary.
        int offset = (bitpos % 8);
        if (offset) {
          ss << "  //   " << get_bits((frame_width_minus_1 >> ((size >> 1) + offset)), offset, (size >> 1) - offset) << " = Frame width: " << frame_width << "\n"; bitpos += offset;
          ss << "  //   " << get_bits((frame_width_minus_1 >> offset), 0, (size >> 1)) << "\n"; bitpos += (size >> 1);
          ss << "  //   " << get_bits((frame_width_minus_1 >> 0), 0, (size >> 1) - offset) << "\n"; bitpos += offset;
        } else {
          ss << "  //   " << get_bits((frame_width_minus_1 >> (size >> 1)), 0, (size >> 1)) << " = Frame width: " << frame_width << "\n"; bitpos += (size >> 1);
          ss << "  //   " << get_bits((frame_width_minus_1 >> (size >> 0)), 0, (size >> 1)) << "\n"; bitpos += (size >> 1);
        }
        if (bitstream.get_bits(size = 16, temp)) frame_height_minus_1 = temp; else return;
        frame_height = frame_height_minus_1 + 1;
        if (offset) {
          ss << "  //   " << get_bits((frame_height_minus_1 >> ((size >> 1) + offset)), offset, (size >> 1) - offset) << " = Frame height: " << frame_height << "\n"; bitpos += offset;
          ss << "  //   " << get_bits((frame_height_minus_1 >> offset), 0, (size >> 1)) << "\n"; bitpos += (size >> 1);
          ss << "  //   " << get_bits((frame_height_minus_1 >> 0), 0, (size >> 1) - offset) << "\n"; bitpos += offset;
        } else {
          ss << "  //   " << get_bits((frame_height_minus_1 >> (size >> 1)), 0, (size >> 1)) << " = Frame height: " << frame_height << "\n"; bitpos += (size >> 1);
          ss << "  //   " << get_bits((frame_height_minus_1 >> (size >> 0)), 0, (size >> 1)) << "\n"; bitpos += (size >> 1);
        }
      }
      //render_size()
      {
        unsigned render_and_frame_size_different;
        unsigned render_width_minus_1;
        unsigned render_height_minus_1;
        
        if (bitstream.get_bits(size = 1, temp)) render_and_frame_size_different = temp; else return;
        ss << "  //   " << get_bits(render_and_frame_size_different, (bitpos % 8), size) << " = Render and frame size different\n"; bitpos += size;
        if (render_and_frame_size_different == 1) {
          if (bitstream.get_bits(size = 16, temp)) render_width_minus_1 = temp; else return;
          render_width = render_width_minus_1 + 1;
          // Not necessarily aligned on a byte boundary.
          int offset = (bitpos % 8);
          if (offset) {
            
            ss << "  //   " << get_bits((render_width_minus_1 >> (8 + offset)), offset, 8 - offset) << " = Render width: " << render_width << "\n";
            ss << "  //   " << get_bits((render_width_minus_1 >> offset), 0, 8) << "\n";
            ss << "  //   " << get_bits((render_width_minus_1 >> 0), 0, offset) << "\n";
          } else {
            ss << "  //   " << get_bits((render_width_minus_1 >> 8), 0, 8) << " = Frame width: " << render_width << "\n";
            ss << "  //   " << get_bits((render_width_minus_1 >> 0), 0, 8) << "\n";
          }
          bitpos += size;
          if (bitstream.get_bits(size = 16, temp)) render_height_minus_1 = temp; else return;
          render_height = render_height_minus_1 + 1;
          offset = (bitpos % 8);
          if (offset) {
            ss << "  //   " << get_bits((render_height_minus_1 >> (8 + offset)), offset, 8 - offset) << " = Render height: " << render_height << "\n";
            ss << "  //   " << get_bits((render_height_minus_1 >> offset), 0, 8) << "\n";
            ss << "  //   " << get_bits((render_height_minus_1 >> 0), 0, offset) << "\n";
          } else {
            ss << "  //   " << get_bits((render_height_minus_1 >> 8), 0, 8) << " = Render height: " << render_height << "\n";
            ss << "  //   " << get_bits((render_height_minus_1 >> 0), 0, 8) << "\n";
          }
          bitpos += size;
        } else {
          render_width = frame_width;
          render_height = frame_height;
        }
      }
      width_ = frame_width;
      height_ = frame_height;
    }
    for (int i = 0; i < 3; i++) {
       unsigned found_ref = 0;
       if (bitstream.get_bits(size = 1, temp)) found_ref = temp; else return;
       ss << "  //   " << get_bits(found_ref, (bitpos % 8) + i, 1) << " = found_ref: [" << i << "] " << (found_ref ? "" : "") << "\n";
    }
    size_header = ((bitstream.offset() + 7) >> 3) - size_descriptor;
    ss << get_bytes(payload, size_descriptor, size_header);
    if ((size_descriptor + size_header) < payload_size) ss << ",";
    ss << "\n";
  }
  ss << "  // VP9 frame body\n";
  ss << get_bytes(payload, size_descriptor + size_header, payload_size - size_descriptor - size_header);
  ss << "};\n\n";
  ss << "  // clang-format on\n";
  packet_bytes_ = ss.str();

  if (nullptr != data && frame_offset < payload_size) {
    memcpy(data, payload + frame_offset, payload_size - frame_offset);
    data_size = payload_size - frame_offset;
  }
}
