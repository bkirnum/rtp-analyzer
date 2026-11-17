#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <cstring>
#include <string>

#include "Container.h"

Container::Container(const std::string file_name, std::ios_base::openmode mode):
     file_media_(file_name.c_str(), mode) {
}

Container::~Container() {
   file_media_.close();
}

container_audio::container_audio(const std::string file_name, std::ios_base::openmode mode):
     Container(file_name, mode) {
}

void container_audio::WriteData(const unsigned char* data, unsigned int a_uiSize) {
   file_media_.write((const char*)data, (int)a_uiSize);
   file_media_.flush();
}

void container_audio::WriteData(const unsigned char* data, unsigned int a_uiSize, unsigned int a_uiOffset) {
  std::streamoff pos = file_media_.tellp();

   if ((pos != -1) && (a_uiOffset > pos)) {
      unsigned int l_uiSilenceSize = (unsigned int)(a_uiOffset - pos);
      uint8_t* l_pBuffer = static_cast<uint8_t*>(malloc(l_uiSilenceSize));
      memset(l_pBuffer, 0, l_uiSilenceSize);
      file_media_.write((const char*)l_pBuffer, l_uiSilenceSize);
      file_media_.flush();
      free(l_pBuffer);
   }
   file_media_.write((const char*)data, a_uiSize);
   file_media_.flush();
}

unsigned int container_audio::ReadData(unsigned char* data, unsigned int a_uiSize) {
   file_media_.read((char*)data, (int)a_uiSize);
   return a_uiSize;
}

container_video::container_video(const std::string file_name, std::ios_base::openmode mode):
     Container(file_name, mode)
   , width_(0)
   , height_(0) {
}

void container_video::WriteData(const unsigned char* data, unsigned int a_uiSize, bool a_bStartOfFrame, uint32_t size1, uint32_t size2) {
   file_media_.write((const char*)data, (int)a_uiSize);
   file_media_.flush();
}

unsigned int container_video::ReadData(unsigned char* data, unsigned int a_uiSize) {
   file_media_.read((char*)data, (int)a_uiSize);
   return a_uiSize;
}
