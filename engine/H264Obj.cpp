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

static std::map<uint8_t, const std::string> nal_unit_map =
{
     { 0, "Unknown(0)"}
   , { 1, "non-IDR(1)"}
   , { 2, "Data Partition A(2)"}
   , { 3, "Data Partition B(3)"}
   , { 4, "Partition(4)"}
   , { 5, "IDR(5)"}
   , { 6, "SEI(6)"}
   , { 7, "SPS(7)"}
   , { 8, "PPS(8)"}
   , { 9, "Access Unit Delimiter(9)"}
   , {10, "End of Sequence(10)"}
   , {11, "End of Stream(11)"}
   , {12, "Filler Data(12)"}
   , {13, "SPS Extension(13)"}
   , {14, "Reserved(14)"}
   , {15, "Reserved(15)"}
   , {16, "Reserved(16)"}
   , {17, "Reserved(17)"}
   , {18, "Reserved(18)"}
   , {19, "Auxiliary(19)"}
   , {20, "Reserved(20)"}
   , {21, "Reserved(21)"}
   , {22, "Reserved(22)"}
   , {23, "Reserved(23)"}
   , {24, "STAP-A(24)"}
   , {25, "STAP-B(25)"}
   , {26, "MTAP-A(26)"}
   , {27, "MTAP-B(27)"}
   , {28, "FU-A(28)"}
   , {29, "FU-B(29)"}
   , {30, "Undefined(30)"}
   , {31, "Undefined(31)"}
};

CH264VideoObj::CH264VideoObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options) {
  frame_size_           = 10;          /// NEED TO UPDATE THIS
  frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}
	
unsigned CH264VideoObj::AddNALBHeaderStartSequence(uint8_t* data, unsigned decode_index) {
  const uint8_t StartSeq[4] = {0x00, 0x00, 0x00, 0x01};
  memcpy((uint8_t*)&data[decode_index], StartSeq, 4);
  return 4;
}

unsigned CH264VideoObj::AddNAL(const uint8_t* payload, unsigned nal_size, uint8_t* data, unsigned decode_index) {
  memcpy((uint8_t*)&data[decode_index], payload, nal_size);
  return nal_size;
}

void CH264VideoObj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  std::stringstream ss;
  unsigned decoded_size = 0;
  packet_is_part_of_key_frame_ = false;
  is_part_of_idr_frame_ = false;
  packet_info_.clear();
  frames_in_packet_ = 0;
  int bit = 0;
  int size;
  int i;
  size_t nal_bytes = payload_size;
  uint8_t mtap_type = 0;

  unsigned temp = 0;
  struct {
    uint8_t TYPE:5; // NAL Unit Type (5 bits)
    uint8_t NRI:2;  // NAL Reference IDC (2 bits)
    uint8_t F:1;    // F-bit (0 - valid NAL, 1 - invalid NAL) (1 bit)
  } NAL, NALFragmented = {0};
  struct {
    uint8_t TYPE:5; // NAL Unit Type (5 bits)
    uint8_t R:1;    // R-bit (Reserved, ignored but must be 0) (1 bit)
    uint8_t E:1;    // E-bit (1 - End of Fragmented NAL Unit) (1 bit)
    uint8_t S:1;    // S-bit (1 - Start of Fragmented NAL Unit) (1 bit)
  } FUHeader = {0};
  uint16_t DON  = 0; // Decoder Order Number (16 bits)
  uint16_t DONB = 0; // Decoder Order Number Base (16 bits)
  uint8_t  DOND = 0; // Decoder Order Number Difference (8 bits)
  uint16_t NALUnitSize = 0; // Single-time aggregation packet NAL Unit Size (16 bits)
  union {
    unsigned _16 : 16; // Timestamp Offset (16 bits)
    unsigned _24 : 24; // Timestamp Offset (24 bits)
  } TS = {0};

  data_size = 0;

  if (nullptr == payload || 0 == payload_size) {
    return;
  }

  bitstream bitstream(payload, payload_size);

  // Read the Initial NAL Header
  if (bitstream.get_bits(1, temp)) NAL.F = temp; else return;
  if (bitstream.get_bits(2, temp)) NAL.NRI = temp; else return;
  if (bitstream.get_bits(5, temp)) NAL.TYPE = temp; else return;
  bit = 8;
  ss << "// clang-format off\n";
  ss << "static uint8_t rtp_h264_p" << packet_number_ << "f" << frame_number_ << "[] = {\n";
  ss << "  // H.264 payload NAL unit \n";
  ss << "  //   " << get_bits(static_cast<unsigned>(NAL.F), 0, 1) << " = F: .\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(NAL.NRI), 1, 2) << " = NRI: .\n";
  ss << "  //   " << get_bits(static_cast<unsigned>(NAL.TYPE), 3, 5) << " = TYPE: .\n";

  if (NAL.F) {
    // Must never be anything but 0 according to H.264 spec.
    data_size = 0;
    return;
  }

  switch (NAL.NRI) {
  case  0:
    // non-IDR coded slice
    break;
  case  1:
    break;
  case  2:
    break;
  case  3:
    break;
  }

  packet_info_ += nal_unit_map[NAL.TYPE];

  if (nullptr == data) return;

  switch (NAL.TYPE) {
  case  0: // undefined / ignore
    break;
  case  1: // Coded Slice of an non-IDR Picture
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  2: // Coded Slice Data Partition A
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  3: // Coded Slice Data Partition B
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  4: // Coded Slice Data Partition C
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  5: // Coded Slice of an IDR Picture
    frames_in_packet_++;
    is_part_of_idr_frame_ = true;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  6: // Supplemental Enhancement Information (SEI)
    frames_in_packet_++;
    packet_is_part_of_key_frame_ = true;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  7: // Sequence Parameter Set (SPS is part of DCI)
    frames_in_packet_++;
    packet_is_part_of_key_frame_ = true;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  8: // Picture Parameter Set (PPS is part of DCI)
    frames_in_packet_++;
    packet_is_part_of_key_frame_ = true;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case  9: // Access Unit Delimiter
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case 10: // End of Sequence
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case 11: // End of Stream
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case 12: // Filler Data
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case 13: // Sequence Parameter Set Extension
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case 14: // Reserved
  case 15: // Reserved
  case 16: // Reserved
  case 17: // Reserved
  case 18: // Reserved
    break;
  case 19: // Coded Slice of an Auxiliary Coded Picture Without Partitioning
    frames_in_packet_++;
    decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
    decoded_size += AddNAL(payload, payload_size, data, decoded_size);
    break;
  case 20: // Reserved
  case 21: // Reserved
  case 22: // Reserved
  case 23: // Reserved
    break;
  case 24: // STAP-A    Single-time aggregation packet
  case 25: // STAP-B    Single-time aggregation packet
    if (NAL.TYPE == 25) {
       ////////////////////////////////////////////////////////////////
       // Bob : Not sure we are supposed to write the DON to the raw video file
       ////////////////////////////////////////////////////////////////
       // Take the initial NAL and DON into account
       if (bitstream.get_bits(16, temp)) DON = temp; else return;
       if (!getBits(payload, nal_bytes, bit, size = 16, &temp)) return;
       bit += size; DON = (uint16_t) temp; temp = 0;
    }
    packet_info_ += " [ ";
    for (i = (bit >> 3), payload += (bit >> 3), nal_bytes -= (bit >> 3); i < (int)payload_size; ) {
       frames_in_packet_++;
       if (bitstream.get_bits(16, temp)) NALUnitSize = temp; else return;
       if (!getBits(payload, nal_bytes, bit = 0, size = 16, &temp)) return;
       bit += size; NALUnitSize = (uint16_t) temp; temp = 0;
       i += (bit >> 3);
       payload += (bit >> 3);
       nal_bytes -= (bit >> 3);
       if (bitstream.get_bits(1, temp)) NAL.F = temp; else return;
       if (bitstream.get_bits(2, temp)) NAL.NRI = temp; else return;
       if (bitstream.get_bits(5, temp)) NAL.TYPE = temp; else return;
       if (!getBits(payload, nal_bytes, bit = 0, size = 1, &temp)) return;
       bit += size; NAL.F = (uint8_t)temp; temp = 0;
       if (!getBits(payload, nal_bytes, bit, size = 2, &temp)) return;
       bit += size; NAL.NRI = (uint8_t)temp; temp = 0;
       if (!getBits(payload, nal_bytes, bit, size = 5, &temp)) return;
       bit += size; NAL.TYPE = (uint8_t)temp; temp = 0;

       packet_info_ += nal_unit_map[NAL.TYPE];
       packet_info_ += " ";

       packet_is_part_of_key_frame_ = ((NAL.TYPE == 6) || (NAL.TYPE == 7) || (NAL.TYPE == 8));
       is_part_of_idr_frame_ = (NAL.TYPE == 5);
       if (NALUnitSize > 0) {
          ////////////////////////////////////////////////////////////////
          // Bob : What do we do if F-bit is set here?  Skip just this NAL?
          // Bob : Do we need to check this NAL Type to see if it's valid as well?
          ////////////////////////////////////////////////////////////////
          if (NALUnitSize > nal_bytes) return;
          decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
          decoded_size += AddNAL(payload, NALUnitSize, data, decoded_size);
          i += NALUnitSize;
          payload += NALUnitSize;
          nal_bytes -= NALUnitSize;
       }
    }
    packet_info_ += "]";
    break;
  case 26: // MTAP16    Multi-time aggregation packet
  case 27: // MTAP24    Multi-time aggregation packet
    // i=3 takes the initial NAL and DONB into account
    if (bitstream.get_bits(16, temp)) DONB = temp; else return;
    if (!getBits(payload, nal_bytes, bit, size = 16, &temp)) return;
    bit += size; DONB = (uint16_t) temp; temp = 0;
    // The loop overwrites NAL.TYPE with each aggregated NAL header.
    mtap_type = NAL.TYPE;
    packet_info_ += " [ ";
    for (i = (bit >> 3), payload += (bit >> 3), nal_bytes -= (bit >> 3); i < (int)payload_size; ) {
       frames_in_packet_++;
       // Read the size of the NAL (Header plus Data)
       if (bitstream.get_bits(16, temp)) NALUnitSize = temp; else break;
       if (!getBits(payload, nal_bytes, bit = 0, size = 16, &temp)) break;
       bit += size; NALUnitSize = (uint16_t) temp; temp = 0;
       // Read the Decoder Order Number Difference
       if (bitstream.get_bits(16, temp)) DOND = temp; else break;
       if (!getBits(payload, nal_bytes, bit, size = 8, &temp)) break;
       bit += size; DOND = (uint8_t)temp; temp = 0;
       // Read the Timestamp Offset
       if (mtap_type == 26) {
          if (bitstream.get_bits(16, temp)) TS._16 = temp; else break;
          if (!getBits(payload, nal_bytes, bit, size = 16, &temp)) break;
          bit += size; TS._16 = (unsigned)temp; temp = 0;
       } else {
          if (bitstream.get_bits(24, temp)) TS._24 = temp; else break;
          if (!getBits(payload, nal_bytes, bit, size = 24, &temp)) break;
          bit += size; TS._24 = (unsigned)temp; temp = 0;
       }
       i += (bit >> 3);
       payload += (bit >> 3);
       nal_bytes -= (bit >> 3);
       // Read the NAL Header in case we need the details.
       if (bitstream.get_bits(1, temp)) NAL.F = temp; else break;
       if (bitstream.get_bits(2, temp)) NAL.NRI = temp; else break;
       if (bitstream.get_bits(5, temp)) NAL.TYPE = temp; else break;
       if (!getBits(payload, nal_bytes, bit = 0, size = 1, &temp)) break;
       bit += size; NAL.F = (uint8_t)temp; temp = 0;
       if (!getBits(payload, nal_bytes, bit, size = 2, &temp)) break;
       bit += size; NAL.NRI = (uint8_t)temp; temp = 0;
       if (!getBits(payload, nal_bytes, bit, size = 5, &temp)) break;
       bit += size; NAL.TYPE = (uint8_t)temp; temp = 0;

       packet_info_ += nal_unit_map[NAL.TYPE];
       packet_info_ += " ";

       if (NALUnitSize > 0) {
          ////////////////////////////////////////////////////////////////
          // Bob : What do we do if F-bit is set here?  Skip just this NAL?
          // Bob : Do we need to check this NAL Type to see if it's valis as well?
          ////////////////////////////////////////////////////////////////
          if (NALUnitSize > nal_bytes) break;
          decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
          decoded_size += AddNAL(payload, NALUnitSize, data, decoded_size);
          i += NALUnitSize; // Includes the NAL Header and Data byte count.
          payload += NALUnitSize;
          nal_bytes -= NALUnitSize;
       }
    }
    packet_info_ += "]";
    break;
  case 28: // FU-A      Fragmentation unit
  case 29: // FU-B      Fragmentation unit
    if (bitstream.get_bits(1, temp)) FUHeader.S = temp; else return;
    if (bitstream.get_bits(1, temp)) FUHeader.E = temp; else return;
    if (bitstream.get_bits(1, temp)) FUHeader.R = temp; else return;
    if (bitstream.get_bits(5, temp)) FUHeader.TYPE = temp; else return;
    if (!getBits(payload, nal_bytes, bit, size = 1, &temp)) return;
    bit += size; FUHeader.S = (uint8_t)temp; temp = 0;
    if (!getBits(payload, nal_bytes, bit, size = 1, &temp)) return;
    bit += size; FUHeader.E = (uint8_t)temp; temp = 0;
    if (!getBits(payload, nal_bytes, bit, size = 1, &temp)) return;
    bit += size; FUHeader.R = (uint8_t)temp; temp = 0;
    if (!getBits(payload, nal_bytes, bit, size = 5, &temp)) return;
    bit += size; FUHeader.TYPE = (uint8_t)temp; temp = 0;
    if (NAL.TYPE == 29) {
       ////////////////////////////////////////////////////////////////
       // Bob : Not sure we are supposed to write the DON to the raw video file
       ////////////////////////////////////////////////////////////////
       if (bitstream.get_bits(16, temp)) DON = temp; else return;
       if (!getBits(payload, nal_bytes, bit, size = 16, &temp)) return;
       bit += size; DON = (uint16_t) temp; temp = 0;
    }
    // If Start bit is set, write the NAL B Header Start Sequence
    if (FUHeader.S) {
       decoded_size += AddNALBHeaderStartSequence(data, decoded_size);
       // Form and write the NAL header
       NALFragmented = NAL;
       NALFragmented.TYPE = FUHeader.TYPE;
       packet_info_ += " [ ";
       packet_info_ += nal_unit_map[FUHeader.TYPE];
       packet_info_ += " ]";
       memcpy((uint8_t*)&data[decoded_size], (uint8_t*)&NALFragmented, 1);
       decoded_size += 1;
    }
    if (NAL.TYPE == 28)
    {
       if (payload_size < 2) return;
       payload += 2;
       decoded_size += AddNAL(payload, payload_size - 2, data, decoded_size);
    } else {
       if (payload_size < 4) return;
       payload += 4;
       decoded_size += AddNAL(payload, payload_size - 4, data, decoded_size);
    }
    if (FUHeader.E) {
       frames_in_packet_++;
    }
    break;
  case 30: // undefined / ignore
  case 31: // undefined / ignore
    break;
  }
  ss << "  // H.264\n";
#if 0
  ss << get_bytes(payload, size_descriptor + size_header, payload_size - size_descriptor - size_header);
#endif
  ss << "};\n\n";
  ss << "  // clang-format on\n";
  packet_bytes_ = ss.str();

  data_size = decoded_size;
}
