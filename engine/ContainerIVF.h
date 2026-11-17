#pragma once

#include <cstdlib>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <queue>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "Container.h"

class ContainerIVF: public container_video {
public:
  ContainerIVF(const std::string file_name, const std::string& codec);
  virtual ~ContainerIVF();

private:
  void WriteFileHeader();
  void WriteFrameHeader();

public:
  void WriteData(const unsigned char* pData, unsigned int a_uiSize, bool a_bStartOfFrame, uint32_t size1, uint32_t size2);

private:
  static const unsigned char  signature[];
  static const unsigned short version;
  static const unsigned short length;
//  static const unsigned char  codec[];
  static const unsigned int   unused;

#pragma pack(push, 1)
  struct {
    uint32_t signature;   //bytes 0-3    signature: 'DKIF'
    uint16_t version;     //bytes 4-5    version (should be 0)
    uint16_t length;      //bytes 6-7    length of header in bytes
    uint32_t codec;       //bytes 8-11   codec FourCC (e.g., 'VP80')
    uint16_t width;       //bytes 12-13  width in pixels
    uint16_t height;      //bytes 14-15  height in pixels
    uint32_t denominator; //bytes 16-19  time base denominator
    uint32_t numerator;   //bytes 20-23  time base numerator
    uint32_t frames;      //bytes 24-27  number of frames in file
    uint32_t unused;      //bytes 28-31  unused
  } file_header_;
#pragma pack(pop)

  unsigned int horiz_scale;
  unsigned int vert_scale;

#pragma pack(push, 1)
  struct {
    uint32_t size;  //bytes 0-3    size of frame in bytes (not including the 12-byte header)
    uint64_t pts;   //bytes 4-11   64-bit presentation timestamp
  } frame_header_;
#pragma pack(pop)

  std::vector<unsigned char> frame_;
};
