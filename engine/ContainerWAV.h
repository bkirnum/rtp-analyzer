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

//Supported WAV formats
#define WAV_AUDIO_FORMAT_PCM        0x0001
//#define WAV_AUDIO_FORMAT_ALAW       0x0006
//#define WAV_AUDIO_FORMAT_ULAW       0x0007
//#define WAV_AUDIO_FORMAT_EXTENSIBLE 0xfffe

struct WAVHeader {
   unsigned int   ChunkID;       //bytes  0- 3   'RIFF'
   unsigned int   ChunkSize;     //bytes  4- 7    
   unsigned int   Format;        //bytes  8-11   'WAVE'

   unsigned int   SubChunk1ID;   //bytes 12-15
   unsigned int   SubChunk1Size; //bytes 16-19
   unsigned short AudioFormat;   //bytes 20-21
   unsigned short NumChannels;   //bytes 22-23
   unsigned int   SampleRate;    //bytes 24-27
   unsigned int   ByteRate;      //bytes 28-31
   unsigned short BlockAlign;    //bytes 32-33
   unsigned short BitsPerSample; //bytes 34-35

   unsigned int   SubChunk2ID;   //bytes 36-39
   unsigned int   SubChunk2Size; //bytes 40-43
};

class ContainerWAV: public container_audio {
public:
  ContainerWAV(const std::string file_name, std::ios_base::openmode mode);
  virtual ~ContainerWAV();

protected:
  WAVHeader file_header_;
};


class ContainerWAVWriter : public ContainerWAV {
public:
  ContainerWAVWriter(const std::string file_name, unsigned short a_usAudioFormat = WAV_AUDIO_FORMAT_PCM, unsigned short a_usBitsPerSample = 16, unsigned int a_uiSampleRate = 8000, unsigned short a_usNumChannels = 1);
  virtual ~ContainerWAVWriter();

private:
  void WriteHeader();

public:
  //Write single channel
  void WriteData(const unsigned char* data, unsigned int a_uiSize);
  //Write single or multiple channels
  void WriteData(const unsigned char* data[], unsigned int a_uiSize, int a_iNumChannels = 1);
  //Write single channel with offset
  void WriteData(const unsigned char* data, unsigned int a_uiSize, unsigned int a_uiOffset);

private:
  std::vector<unsigned char> interleave_buffer_;
};


class ContainerWAVReader : public ContainerWAV {
public:
  ContainerWAVReader(const std::string file_name);
  virtual ~ContainerWAVReader();

private:
  void ReadHeader();

public:
  unsigned int ReadData(unsigned char* data, unsigned int a_uiSize);
  unsigned int ReadData(short* data, unsigned int a_uiSize);
  int GetSampleRate();
  unsigned int GetDataSize();

private:
  unsigned int data_size_read_;
};
