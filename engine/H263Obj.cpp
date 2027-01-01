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

CH263Obj::CH263Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor_video(packet, codec, options) {
  frame_size_           = 10;          /// NEED TO UPDATE THIS
  frame_rate_ = 10.0;    /// NEED TO UPDATE THIS
}

enum Source_Format_t {forbidden, sub_QCIF, QCIF, CIF, FOURCIF, SIXTEENCIF, reserved, extended_PTYPE};

void CH263Obj::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size)
{
  unsigned l_uiDecodedSize = 0;
  packet_is_part_of_key_frame_ = false;
  frames_in_packet_ = 0;
  data_size = 0;
  if (payload == nullptr || data == nullptr || payload_size < 2) return;
  char H263PayloadOffset = 0;
  char skipByte = 0;
  int bit=0;
  int size=0;
  bool Insert0000 = false;
  unsigned temp = 0;

  bitstream bitstream(payload, payload_size);

  if (codec_ == "h263")
  {
    char head2190   = ((char *)payload)[0];
    // char head2190_1 = ((char *)payload)[1];
    char sbit = ( char )( (head2190 & 0x38) >> 3 );
    // char ebit = ( char )( (head2190 & 0x07) >> 0 );
    switch (head2190 & 0xC0)
    {
    case 0x00:
       /* MODE A */
       H263PayloadOffset = 4;
       break;
    case 0x80:
       /* MODE B */
       H263PayloadOffset = 8;
       break;
    case 0xC0:
       /* MODE C */
       H263PayloadOffset = 12;
       break;
    default:
       // Should not get here ideally
       break;
    }
    /*
     * If the packet bitstream data starts not from the byte boundary,
     * assume that the last byte of the previous packet contains the whole byte
     * therefore skip the first byte to avoid duplications and screwed up streams
     */
    skipByte = ( char )( (0 == sbit) ? 0 : 1 );
  }
  // Handles H.263+ (1998) and H.263++ (2000) RFC2429 / RFC4629
  else
  {
//         struct
//         {
//            uint16_t RR    : 5;
//            uint16_t P     : 1;
//            uint16_t V     : 1;
//            uint16_t PLEN  : 6;
//            uint16_t PEBIT : 3;
//         } H263_Header = {0};
    unsigned RR    = 0;
    unsigned P     = 0;
    unsigned V     = 0;
    unsigned PLEN  = 0;
    unsigned PEBIT = 0;

//         getBits (payload, bit=0, size=16, &H263_Header); bit+=size;
//         H263PayloadOffset += sizeof (H263_Header);
    if (bitstream.get_bits(5, temp)) RR = temp; else return;
    if (bitstream.get_bits(1, temp)) P = temp; else return;
    if (bitstream.get_bits(1, temp)) V = temp; else return;
    if (bitstream.get_bits(6, temp)) PLEN = temp; else return;
    if (bitstream.get_bits(3, temp)) PEBIT = temp; else return;
    if (!getBits (payload, payload_size, bit=0, size=5, &RR)) return; bit+=size;
    if (!getBits (payload, payload_size, bit, size=1, &P)) return; bit+=size;
    if (!getBits (payload, payload_size, bit, size=1, &V)) return; bit+=size;
    if (!getBits (payload, payload_size, bit, size=6, &PLEN)) return; bit+=size;
    if (!getBits (payload, payload_size, bit, size=3, &PEBIT)) return; bit+=size;
    H263PayloadOffset += 2;
    // Indicates the 00 00 bytes for start codes have been removed and need to be added back in.
    if (P)
    {
       Insert0000 = true;
    }
    // Indicates the presence of the Video Redundancy Coding field (8 bits).
    if (V)
    {
       unsigned VRC = 0;
       if (bitstream.get_bits(8, temp)) VRC = temp; else return;
       if (!getBits (payload, payload_size, bit, size=8, &VRC)) return; bit+=size;
       H263PayloadOffset += 1;
    }
    if (PLEN)
    {
       H263PayloadOffset += ( char )PLEN;
    }
  }
  if (H263PayloadOffset < 0) H263PayloadOffset = 0;
  const size_t offset = static_cast<size_t>(H263PayloadOffset) + static_cast<size_t>(skipByte < 0 ? 0 : skipByte);
  if (offset >= payload_size) return;
  const uint8_t *pData = payload + offset;
  const size_t remain = payload_size - offset;
  //is it a Picture Start Code (PSC)?
  if (remain >= 3 && ((!Insert0000 && ((pData[0] == 0x00) && (pData[1] == 0x00) && ((pData[2] & 0xFC) == 0x80))) ||
     ( Insert0000 && ((pData[0] & 0xFC) == 0x80))))
  {
    uint8_t temporal_reference;
    uint8_t PTYPE_bit1;
    uint8_t PTYPE_bit2;
    uint8_t Split_screen_indicator;
    uint8_t Document_camera_indicator;
    uint8_t Full_Picture_Freeze_Release;
    uint8_t uSource_Format;
    Source_Format_t Source_Format;
    uint8_t Picture_Coding_Type = 0;
    uint8_t Optional_Unrestricted_Motion_Vector_mode;
    uint8_t Optional_Syntax_based_Arithmetic_Coding_mode;
    uint8_t Optional_Advanced_Prediction_mode;
    uint8_t Optional_PB_frames_mode;

    frames_in_packet_++;
    bit = Insert0000 ? 6 : 22;
    if (bitstream.get_bits(8, temp)) temporal_reference = temp; else return;
    if (bitstream.get_bits(1, temp)) PTYPE_bit1 = temp; else return;
    if (bitstream.get_bits(1, temp)) PTYPE_bit2 = temp; else return;
    if (!getBits (pData, remain, bit, size=8, &temporal_reference)) return; bit+=size;
    if (!getBits (pData, remain, bit, size=1, &PTYPE_bit1)) return; bit+=size;
    if (!getBits (pData, remain, bit, size=1, &PTYPE_bit2)) return; bit+=size;

    if (bitstream.get_bits(1, temp)) Split_screen_indicator = temp; else return;
    if (bitstream.get_bits(1, temp)) Document_camera_indicator = temp; else return;
    if (bitstream.get_bits(1, temp)) Full_Picture_Freeze_Release = temp; else return;
    if (bitstream.get_bits(3, temp)) uSource_Format = temp; else return;
    if (!getBits (pData, remain, bit, size=1, &Split_screen_indicator)) return; bit+=size;
    if (!getBits (pData, remain, bit, size=1, &Document_camera_indicator)) return; bit+=size;
    if (!getBits (pData, remain, bit, size=1, &Full_Picture_Freeze_Release)) return; bit+=size;
    if (!getBits (pData, remain, bit, size=3, &uSource_Format)) return; bit+=size;
    Source_Format = (Source_Format_t) (uSource_Format & 0x07);
    if (Source_Format != extended_PTYPE)
    {
       if (bitstream.get_bits(1, temp)) Picture_Coding_Type = temp; else return;
       if (bitstream.get_bits(1, temp)) Optional_Unrestricted_Motion_Vector_mode = temp; else return;
       if (bitstream.get_bits(1, temp)) Optional_Syntax_based_Arithmetic_Coding_mode = temp; else return;
       if (bitstream.get_bits(1, temp)) Optional_Advanced_Prediction_mode = temp; else return;
       if (bitstream.get_bits(1, temp)) Optional_PB_frames_mode = temp; else return;
       if (!getBits (pData, remain, bit, size=1, &Picture_Coding_Type)) return; bit+=size;
       if (!getBits (pData, remain, bit, size=1, &Optional_Unrestricted_Motion_Vector_mode)) return; bit+=size;
       if (!getBits (pData, remain, bit, size=1, &Optional_Syntax_based_Arithmetic_Coding_mode)) return; bit+=size;
       if (!getBits (pData, remain, bit, size=1, &Optional_Advanced_Prediction_mode)) return; bit+=size;
       if (!getBits (pData, remain, bit, size=1, &Optional_PB_frames_mode)) return; bit+=size;
    }
    packet_is_part_of_key_frame_=(Picture_Coding_Type==0);
  }
#if 0
  if (!Insert0000) {
    fwrite(pData, payload_size-H263PayloadOffset-skipByte, 1, m_pFileMedia);
    l_uiDecodedSize = payload_size-H263PayloadOffset-skipByte;
  } else {
    const uint8_t Zeros[2] = {0, 0};
    fwrite (Zeros, 2, 1, m_pFileMedia);
    fwrite (pData, payload_size-H263PayloadOffset-skipByte, 1, m_pFileMedia);
    l_uiDecodedSize = payload_size-H263PayloadOffset-skipByte+2;
  }
#else
  if (!Insert0000) {
    if (remain == 0) return;
    memcpy(data, pData, remain);
    l_uiDecodedSize = static_cast<unsigned>(remain);
  } else {
    if (remain + 2 > 100000) return;
    data[0] = 0x00;
    data[1] = 0x00;
    memcpy(&data[2], pData, remain);
    l_uiDecodedSize = static_cast<unsigned>(remain + 2);
  }
#endif
  data_size = l_uiDecodedSize;
}
