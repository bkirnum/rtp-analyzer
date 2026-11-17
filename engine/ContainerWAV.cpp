#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <cstring>
#include <string>

#include "Container.h"
#include "ContainerWAV.h"

ContainerWAV::ContainerWAV(const std::string file_name, std::ios_base::openmode mode) :
  container_audio(file_name, mode) {
}

ContainerWAV::~ContainerWAV() {
}

ContainerWAVWriter::ContainerWAVWriter(
    const std::string file_name
  , unsigned short a_usAudioFormat
  , unsigned short a_usBitsPerSample
  , unsigned int a_uiSampleRate
  , unsigned short a_usNumChannels) :
     ContainerWAV(file_name, std::fstream::out | std::fstream::binary) {
  const std::string ChunkID("RIFF");
  const std::string Format("WAVE");
  const std::string SubChunk1ID("fmt ");
  const std::string SubChunk2ID("data");
  memcpy((uint8_t*)&file_header_.ChunkID, (const uint8_t*)ChunkID.c_str(), 4);
  file_header_.ChunkSize = 0;
  memcpy((uint8_t*)&file_header_.Format, (const uint8_t*)Format.c_str(), 4);

  memcpy((uint8_t*)&file_header_.SubChunk1ID, (const uint8_t*)SubChunk1ID.c_str(), 4);
  file_header_.SubChunk1Size = 16;
  file_header_.AudioFormat   = a_usAudioFormat;
  file_header_.NumChannels   = a_usNumChannels;
  file_header_.SampleRate    = a_uiSampleRate;
  file_header_.BlockAlign    = a_usNumChannels * a_usBitsPerSample / 8;
  file_header_.BitsPerSample = a_usBitsPerSample;
  file_header_.ByteRate      = a_uiSampleRate * a_usNumChannels * a_usBitsPerSample / 8;

  memcpy((uint8_t*)&file_header_.SubChunk2ID, (const uint8_t*)SubChunk2ID.c_str(), 4);
  file_header_.SubChunk2Size = 0;

  WriteHeader();  //Will be updated later

  if (a_usNumChannels > 1) {
    interleave_buffer_.resize(65535);
  }
}

ContainerWAVWriter::~ContainerWAVWriter() {
  //Update the file header, if we had any frames.
  if (file_header_.SubChunk2Size > 0) {
    WriteHeader();
  }
}

void ContainerWAVWriter::WriteHeader() {
  std::streamoff pos = 0;

  file_media_.seekp(std::ios_base::beg);
  file_media_.write((const char*)&file_header_, sizeof(WAVHeader));
  file_media_.flush();
  pos = file_media_.tellp();
}

void ContainerWAVWriter::WriteData(const unsigned char* data, unsigned int a_uiSize) {
  file_header_.SubChunk2Size += a_uiSize;
  file_media_.write((const char*)data, a_uiSize);
}

void ContainerWAVWriter::WriteData(const unsigned char* data[], unsigned int a_uiSize, int a_iNumChannels) {
  if ((file_header_.NumChannels > 1) && (file_header_.NumChannels == a_iNumChannels)) {
   //int l_iNumSamples = (a_uiSize / (m_FileHeader.BitsPerSample / 8));
   //IppStatus l_Status = ippsInterleave_16s((const Ipp16s**)data, a_iNumChannels, l_iNumSamples, (Ipp16s*)&m_InterleaveBuffer[0]);
  }
  file_header_.SubChunk2Size += a_uiSize;
  file_media_.write((const char*)&interleave_buffer_[0], a_uiSize * a_iNumChannels);
}

void ContainerWAVWriter::WriteData(const unsigned char* data, unsigned int a_uiSize, unsigned int a_uiOffset) {
  unsigned int l_uiWAVHeaderSize = sizeof(WAVHeader);
  unsigned int l_uiSilenceSize = 0;
  unsigned int l_uiOverlapSize = 0;
  std::streamoff pos = 0;

  file_media_.seekp(0, std::ios_base::end);
  pos = file_media_.tellp();
  if (a_uiOffset > (pos - l_uiWAVHeaderSize)) {
    l_uiSilenceSize = a_uiOffset - (unsigned int)(pos - (std::streamoff)l_uiWAVHeaderSize);
    uint8_t* l_pBuffer = new uint8_t[l_uiSilenceSize];
    memset(l_pBuffer, 0, l_uiSilenceSize);
    file_media_.write((const char*)l_pBuffer, l_uiSilenceSize);
    delete [] l_pBuffer;
  }
  if (a_uiOffset < (pos - l_uiWAVHeaderSize)) {
    l_uiOverlapSize = (unsigned int)(pos - (std::streamoff)l_uiWAVHeaderSize) - a_uiOffset;
    file_media_.seekp(a_uiOffset);
    l_uiOverlapSize = (l_uiOverlapSize > a_uiSize) ? a_uiSize : l_uiOverlapSize;
  }
  file_header_.SubChunk2Size += (a_uiSize - l_uiOverlapSize + l_uiSilenceSize);
  file_media_.write((const char*)data, a_uiSize);
  file_media_.seekp(0, std::ios_base::end);
}

ContainerWAVReader::ContainerWAVReader(const std::string file_name) :
     ContainerWAV(file_name, std::fstream::in | std::fstream::binary)
   , data_size_read_(0) {
  ReadHeader();
}

ContainerWAVReader::~ContainerWAVReader() {
}

void ContainerWAVReader::ReadHeader() {
  int l_iWAVHeaderSize = sizeof(WAVHeader);
  file_media_.read((char*)&file_header_, l_iWAVHeaderSize);
}

unsigned int ContainerWAVReader::ReadData(unsigned char* data, unsigned int a_uiSize) {
  unsigned int l_uiSizeAvailable = 0;
  unsigned int l_uiSizeRead = a_uiSize;

  if (data_size_read_ >= file_header_.SubChunk2Size) return 0;
  l_uiSizeAvailable = (file_header_.SubChunk2Size - data_size_read_);
  if (l_uiSizeRead > l_uiSizeAvailable) {
    l_uiSizeRead = l_uiSizeAvailable;
  }
  file_media_.read((char*)data, l_uiSizeRead);
  data_size_read_ += (l_uiSizeRead * sizeof(char));
  return l_uiSizeRead;
}

unsigned int ContainerWAVReader::ReadData(short* data, unsigned int a_uiSize) {
  unsigned int l_uiSizeAvailable = 0;
  unsigned int l_uiSizeRead = (a_uiSize * sizeof(short));

  if (data_size_read_ >= file_header_.SubChunk2Size) return 0;
  l_uiSizeAvailable = (file_header_.SubChunk2Size - data_size_read_);
  if (l_uiSizeRead > l_uiSizeAvailable) {
    l_uiSizeRead = l_uiSizeAvailable;
  }
  file_media_.read((char*)data, l_uiSizeRead);
  //IppStatus l_Status = ippsSwapBytes_16u_I((Ipp16u*)data, (l_uiSizeRead / sizeof(short)));
  data_size_read_ += l_uiSizeRead;
  return (l_uiSizeRead / sizeof(short));
}

int ContainerWAVReader::GetSampleRate() {
  return (int)file_header_.SampleRate;
}

unsigned int ContainerWAVReader::GetDataSize() {
  return file_header_.SubChunk2Size;
}
