#pragma once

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


class Container {
public:
  Container(const std::string file_name, std::ios_base::openmode mode);
  virtual ~Container();

protected:
  std::fstream file_media_;
};


class container_audio:public Container {
public:
  container_audio(const std::string file_name, std::ios_base::openmode mode);
  virtual ~container_audio() {};
  virtual void WriteData(const unsigned char* data, unsigned int a_uiSize);
  virtual void WriteData(const unsigned char* data, unsigned int a_uiSize, unsigned int a_uiOffset);
  virtual unsigned int ReadData(unsigned char* data, unsigned int a_uiSize);
};


class container_video:public Container {
public:
  container_video(const std::string file_name, std::ios_base::openmode mode);
  virtual ~container_video() {};
  virtual void WriteData(const unsigned char* data, unsigned int a_uiSize, bool a_bStartOfFrame = true, uint32_t size1 = 0, uint32_t size2 = 0);
  virtual unsigned int ReadData(unsigned char* data, unsigned int a_uiSize);
  void SetWidth(unsigned short width) {width_  = width;};
  void SetHeight(unsigned short height) {height_ = height;};

protected:
  unsigned short width_;
  unsigned short height_;
};
