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

CVP8Obj::CVP8Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options)
   , width_(0)
   , height_(0)
   , horiz_scale(0)
   , vert_scale(0) {
   frame_size_ = 10;      /// NEED TO UPDATE THIS
   frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}

void CVP8Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  std::stringstream ss;
  int size_descriptor = 0;
  int size_header = 0;
  int keyframe_header_size = 0;
  unsigned temp = 0;
  struct {
    uint8_t PartID:3;      // Partition index.
    uint8_t R1:1;          // Reserved.
    uint8_t S:1;           // Start of VP8 partition.
    uint8_t N:1;           // Non-reference frame.
    uint8_t R0:1;          // Reserved.
    uint8_t X:1;           // Extended control bits present.
    // X:
    uint8_t RSV:4;         // Reserved.
    uint8_t K:1;           // KEYIDX present.
    uint8_t T:1;           // TID present.
    uint8_t L:1;           // TL0PICIDX present.
    uint8_t I:1;           // PictureID present.
    // I:
    uint16_t PictureID:15; // 7 or 15 bit Picture ID
    uint16_t M:1;          // Extension flag.
    // L:
    uint8_t TL0PICIDX:8;   // Temporal level zero index.
    // T/K:
    uint8_t KEYIDX:5;      // Temporal key frame index.
    uint8_t Y:1;           // Layer sync bit.
    uint8_t TID:2;         // Temporal layer index.
  } descriptor = {0};
  struct {
    uint8_t P:1;           // Inverse key frame flag.
    uint8_t VER:3;         // A version number as defined in [RFC6386].
    uint8_t H:1;           // Show frame bit as defined in [RFC6386].
    uint8_t Size0:3;       // The size of the first partition size in bytes is calculated
    uint8_t Size1:8;       // from the 19 bits in Size0, Size1, and Size2 as 1stPartitionSize =
    uint8_t Size2:8;       // Size0 + 8 * Size1 + 2048 * Size2.
  } vp8_payload_header = {0};
  uint32_t first_partition_size = 0;

  packet_is_part_of_key_frame_ = false;
  is_part_of_idr_frame_ = false;
  frames_in_packet_ = 0;
  data_size = 0;

  if (nullptr == payload || 0 == payload_size) {
    return;
  }

  bitstream bitstream(payload, payload_size);

  ///////////////////////////////////////////////////////////////////
  // VP8 Descriptor
  ///////////////////////////////////////////////////////////////////

  // Read the required part of the VP8 payload descriptor
  if (bitstream.get_bits(1, temp)) descriptor.X = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.R0 = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.N = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.S = temp; else return;
  if (bitstream.get_bits(1, temp)) descriptor.R1 = temp; else return;
  if (bitstream.get_bits(3, temp)) descriptor.PartID = temp; else return;
  ss << "// clang-format off\n";
  ss << "static uint8_t rtp_vp8_p" << packet_number_ << "f" << frame_number_ << "[] = {\n";
  ss << "  // VP8 payload descriptor\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.X), 0, 1) << " = X bit: Extended control bits present.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.R0), 1, 1) << " = R bit: Bit reserved for future use.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.N), 2, 1) << " = N bit: Non-reference frame.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.S), 3, 1) << " = S bit: Start of VP8 partition.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.R1), 4, 1) << " = R bit: Bit reserved for future use.\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.PartID), 5, 3) << " = PID: Partition index.\n";

  if (descriptor.X) {
    // Read the optional extension bit field
    if (bitstream.get_bits(1, temp)) descriptor.I = temp; else return;
    if (bitstream.get_bits(1, temp)) descriptor.L = temp; else return;
    if (bitstream.get_bits(1, temp)) descriptor.T = temp; else return;
    if (bitstream.get_bits(1, temp)) descriptor.K = temp; else return;
    if (bitstream.get_bits(4, temp)) descriptor.RSV = temp; else return;
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.I), 0, 1) << " = I bit: PictureID present.\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.L), 1, 1) << " = L bit: TL0PICIDX present.\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.T), 2, 1) << " = T bit: TID present.\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.K), 3, 1) << " = K bit: KEYIDX present.\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.RSV), 4, 4) << " = RSV: Reserved for future use.\n";

    if (descriptor.I) {
      // Read the optional picture ID bit field
      if (bitstream.get_bits(1, temp)) descriptor.M = temp; else return;
      if (bitstream.get_bits(7, temp)) descriptor.PictureID = temp; else return;
      ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.M), 0, 1) << " = M bit: PictureID present.\n";
      if (descriptor.M) {
        // Read the optional picture ID least significant 8 bits
        if (!bitstream.get_bits(8, temp)) return;
        descriptor.PictureID = (descriptor.PictureID << 8) + temp; temp = 0;
        ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.PictureID), 1, 7) << " = PictureID bit: Picture ID (15 bits).\n";
        ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.PictureID >> 8), 0, 8) << " \n";
      } else {
        ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.PictureID), 1, 7) << " = PictureID bit: Picture ID (7 bits).\n";
      }
    }
    if (descriptor.L) {
      // Read the optional temporal level zero index.
      if (bitstream.get_bits(8, temp)) descriptor.TL0PICIDX = temp; else return;
      ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.TL0PICIDX), 0, 8) << " TL0PICIDX = Temporal level zero index.\n";
    }
    if ((descriptor.T) || (descriptor.K)) {
      // Read the optional temporal layer info.
      if (bitstream.get_bits(2, temp)) descriptor.TID = temp; else return;
      if (bitstream.get_bits(1, temp)) descriptor.Y = temp; else return;
      if (bitstream.get_bits(5, temp)) descriptor.KEYIDX = temp; else return;
      ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.TID), 0, 2) << " TID = Temporal-layer index.\n";
      ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.Y), 2, 1) << " Y = Layer sync bit.\n";
      ss << "  //   " << get_bits(static_cast<unsigned>(descriptor.KEYIDX), 3, 5) << " KEYIDX = Temporal key frame index.\n";
    }
  }

  // The descriptor is byte aligned. Width and height are read from the
  // raw payload, so this has to skip every descriptor byte, not stay 0.
  size_descriptor = static_cast<int>(bitstream.offset() >> 3);

  ///////////////////////////////////////////////////////////////////
  // VP8 Payload Header
  ///////////////////////////////////////////////////////////////////

  //If the VP8 payload header is present, read the 1st 3 octets
  //This indicates the start of a frame (Startof Partition with Index 0)
  if ((descriptor.S == 1) && (descriptor.PartID == 0)) {
    ss << "  // VP8 payload header\n";
    if (bitstream.get_bits(3, temp)) vp8_payload_header.Size0 = temp; else return;
    if (bitstream.get_bits(1, temp)) vp8_payload_header.H = temp; else return;
    if (bitstream.get_bits(3, temp)) vp8_payload_header.VER = temp; else return;
    if (bitstream.get_bits(1, temp)) vp8_payload_header.P = temp; else return;
    if (bitstream.get_bits(8, temp)) vp8_payload_header.Size1 = temp; else return;
    if (bitstream.get_bits(8, temp)) vp8_payload_header.Size2 = temp; else return;
    ss << "  //   " << get_bits(static_cast<unsigned>(vp8_payload_header.Size0), 0, 3) << " Size0 = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(vp8_payload_header.H), 3, 1) << " H bit = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(vp8_payload_header.VER), 4, 3) << " VER = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(vp8_payload_header.P), 7, 1) << " P = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(vp8_payload_header.Size1), 0, 8) << " Size1 = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(vp8_payload_header.Size2), 0, 8) << " Size2 = .\n";
    size_header += 3;
    if (vp8_payload_header.P == 0) {
      packet_is_part_of_key_frame_ = true;
    }
    first_partition_size = (vp8_payload_header.Size0) + (8 * vp8_payload_header.Size1) + (2048 * vp8_payload_header.Size2);
  }
  ///////////////////////////////////////////////////////////////////
  // VP8 Payload
  ///////////////////////////////////////////////////////////////////
  if ((descriptor.S == 1) && (descriptor.PartID == 0) && (vp8_payload_header.P == 0)) {
    ///////////////////////////////////////////////////////////////////
    // Key Frame Header
    ///////////////////////////////////////////////////////////////////

    //Look for the start code to see if this is a key frame.
    //
    //   Start code byte 0     0x9d
    //   Start code byte 1     0x01
    //   Start code byte 2     0x2a
    //
    //   16 bits      :     (2 bits Horizontal Scale << 14) | Width (14 bits)
    //   16 bits      :     (2 bits Vertical Scale << 14) | Height (14 bits)
    uint8_t StartCodeBytes[3];
    if (bitstream.get_bits(8, temp)) StartCodeBytes[0] = temp; else return;
    if (bitstream.get_bits(8, temp)) StartCodeBytes[1] = temp; else return;
    if (bitstream.get_bits(8, temp)) StartCodeBytes[2] = temp; else return;
    ss << "  //   " << get_bits(static_cast<unsigned>(StartCodeBytes[0]), 0, 8) << " Start Code 0 = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(StartCodeBytes[1]), 0, 8) << " Start Code 1 = .\n";
    ss << "  //   " << get_bits(static_cast<unsigned>(StartCodeBytes[2]), 0, 8) << " Start Code 2 = .\n";
    keyframe_header_size += 3;
    if ((StartCodeBytes[0] == 0x9d) && (StartCodeBytes[1] == 0x01) && (StartCodeBytes[2] == 0x2a)) {
      const size_t wh_offset = static_cast<size_t>(size_descriptor)
          + static_cast<size_t>(size_header)
          + static_cast<size_t>(keyframe_header_size);
      // Little-endian width and height. A short packet must not read past the end.
      if (wh_offset + 4 > payload_size) {
        return;
      }
      width_ = static_cast<uint16_t>(payload[wh_offset] | (static_cast<unsigned>(payload[wh_offset + 1]) << 8));
      keyframe_header_size += 2;
      height_ = static_cast<uint16_t>(payload[wh_offset + 2] | (static_cast<unsigned>(payload[wh_offset + 3]) << 8));
      keyframe_header_size += 2;
      horiz_scale = (width_ & 0xc000) >> 14;
      vert_scale = (height_ & 0xc000) >> 14;
      width_ &= 0x3fff;
      height_ &= 0x3fff;
      //TBD - How to handle the scaling . . .
      //The scaling specifications for each dimension are encoded as follows.
      //          +-------+--------------------------------------+
      //          | Value | Scaling                              |
      //          +-------+--------------------------------------+
      //          | 0     | No upscaling (the most common case). |
      //          | 1     | Upscale by 5/4.                      |
      //          | 2     | Upscale by 5/3.                      |
      //          | 3     | Upscale by 2.                        |
      //          +-------+--------------------------------------+
    }
  }

  ss << "  // VP8 frame body\n";
  ss << get_bytes(payload, size_descriptor + size_header, payload_size - size_descriptor - size_header);
  ss << "};\n\n";
  ss << "  // clang-format on\n";
  packet_bytes_ = ss.str();

  if (nullptr != data && static_cast<size_t>(size_descriptor) < payload_size) {
    memcpy(data, payload + size_descriptor, payload_size - size_descriptor);
    data_size = payload_size - size_descriptor;
  }
  return;
}
