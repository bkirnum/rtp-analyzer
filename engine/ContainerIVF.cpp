#include <cstdlib>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <cstring>
#include <string>

#include "ContainerIVF.h"

const unsigned char  ContainerIVF::signature[] = "DKIF";
const unsigned short ContainerIVF::version = 0;
const unsigned short ContainerIVF::length = 32;
//const unsigned char  ContainerIVF::codec[] = "VP80";
const unsigned int   ContainerIVF::unused = 0;

ContainerIVF::ContainerIVF(const std::string file_name, const std::string& codec):
     container_video(file_name, std::ios_base::out | std::ios_base::binary) {
  memcpy((uint8_t*)&file_header_.signature, signature, 4);
  file_header_.version = version;
  file_header_.length  = length;
  if (std::string::npos != codec.find("VP8")) {
    memcpy((uint8_t*)&file_header_.codec, (const uint8_t*)"VP80", 4);
  } else if (std::string::npos != codec.find("VP9")) {
    memcpy((uint8_t*)&file_header_.codec, (const uint8_t*)"VP90", 4);
  } else {
    //Not VP8 or VP9
  }
  file_header_.width   = width_;
  file_header_.height  = height_;
  file_header_.denominator = 1000;
  file_header_.numerator   = 30000;
  file_header_.frames  = 0;
  file_header_.unused  = unused;
  WriteFileHeader();  //Will be updated later
  frame_header_.size = 0;
  frame_header_.pts = 0;
}

ContainerIVF::~ContainerIVF() {
  //Write the frame header for the last frame, if one exists.
  if (frame_.size() > 0) {
    WriteFrameHeader();
    file_media_.write((const char*)frame_.data(), frame_.size());
    frame_.clear();
  }
  //Update the file header, if we had any frames.
  if (file_header_.frames > 0)
    WriteFileHeader();
}

void ContainerIVF::WriteFileHeader() {
  file_header_.width  = width_;
  file_header_.height = height_;
  file_media_.seekp(std::ios_base::beg);
  file_media_.write((const char*)&file_header_, sizeof(file_header_));
}

void ContainerIVF::WriteFrameHeader() {
  file_header_.frames++;
  file_media_.write((const char*)&frame_header_, sizeof(frame_header_));
  frame_header_.size = 0;
  frame_header_.pts++;
}

void ContainerIVF::WriteData(const unsigned char* data, unsigned int a_uiSize, bool a_bStartOfFrame, uint32_t size1, uint32_t size2) {
  std::ostringstream vp8_payload_header1;
  std::ostringstream vp8_payload_header2;
  std::ostringstream vp8_payload_header3;
  if (a_bStartOfFrame) {
    // If there a frame in progress, we are done so write it and start next.
    if (frame_.size() > 0) {
      WriteFrameHeader();
      vp8_payload_header1 << std::setfill('0') << std::hex
      << std::setw(2) << (unsigned int)((uint8_t*)frame_.data())[0] << ":"
      << std::setw(2) << (unsigned int)((uint8_t*)frame_.data())[1] << ":"
      << std::setw(2) << (unsigned int)((uint8_t*)frame_.data())[2];
      file_media_.write((const char*)frame_.data(), frame_.size());
      // Start of new frame
      frame_.clear();
    }
  }
  vp8_payload_header2 << std::setfill('0') << std::hex
    << std::setw(2) << (unsigned int)data[0] << ":"
    << std::setw(2) << (unsigned int)data[1] << ":"
    << std::setw(2) << (unsigned int)data[2];
  frame_.insert(frame_.end(), &data[0], &data[a_uiSize]);
  vp8_payload_header3 << std::setfill('0') << std::hex
    << std::setw(2) << (unsigned int)((uint8_t*)frame_.data())[0] << ":"
    << std::setw(2) << (unsigned int)((uint8_t*)frame_.data())[1] << ":"
    << std::setw(2) << (unsigned int)((uint8_t*)frame_.data())[2];
  frame_header_.size += a_uiSize;
}
