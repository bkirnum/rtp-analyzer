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

#include "MediaExtractor.h"

class CAMRWBObj:public media_extractor_audio {
public:
  CAMRWBObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CAMRWBObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;

  bool octet_aligned_;
};

class CG711Obj : public media_extractor_audio {
public:
  CG711Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
private:
  static const int16_t ulaw_to_linear_[256];
  static const int16_t alaw_to_linear_[256];
};

class CG722Obj : public media_extractor_audio {
public:
  CG722Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CG722Obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CG723Obj : public media_extractor_audio {
public:
  CG723Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CG723Obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CG726Obj : public media_extractor_audio {
public:
  CG726Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CG726Obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CG729Obj : public media_extractor_audio {
public:
  CG729Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CG729Obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};


class CGSMAMRObj : public media_extractor_audio {
public:
  CGSMAMRObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CGSMAMRObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CGSMFRObj : public media_extractor_audio {
public:
  CGSMFRObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CGSMFRObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CH261Obj : public media_extractor_video {
public:
  CH261Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
};


class CH263Obj : public media_extractor_video {
public:
  CH263Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
};

class CH264VideoObj : public media_extractor_video {
public:
  CH264VideoObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  unsigned AddNALBHeaderStartSequence(uint8_t* data, unsigned a_uiDecodeIndex);
  unsigned AddNAL (const uint8_t* payload, unsigned NALSize, uint8_t* data, unsigned a_uiDecodeIndex);
};

class CMPEG4VideoObj : public media_extractor_video {
public:
  CMPEG4VideoObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
};

class CEVRCObj : public media_extractor_audio {
public:
  CEVRCObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
};

class CVP8Obj : public media_extractor_video {
public:
  CVP8Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CVP8Obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
  uint16_t GetWidth() {return width_;};
  uint16_t GetHeight() {return height_;};

private:
  uint16_t width_;
  uint16_t height_;

  unsigned horiz_scale;
  unsigned vert_scale;
};

class CVP9Obj : public media_extractor_video {
public:
  CVP9Obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CVP9Obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
  uint16_t GetWidth() {return width_;};
  uint16_t GetHeight() {return height_;};

private:
  uint16_t width_;
  uint16_t height_;

  unsigned horiz_scale;
  unsigned vert_scale;
};

class av1obj : public media_extractor_video {
public:
  av1obj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~av1obj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);
  uint16_t GetWidth() { return width_; };
  uint16_t GetHeight() { return height_; };

private:
  uint16_t width_;
  uint16_t height_;

  unsigned horiz_scale;
  unsigned vert_scale;
};

class COpusObj:public media_extractor_audio {
public:
  COpusObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~COpusObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CiLBCObj:public media_extractor_audio {
public:
  CiLBCObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CiLBCObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CSpeexObj :public media_extractor_audio {
public:
  CSpeexObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CSpeexObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};

class CRedObj :public media_extractor_audio {
public:
  CRedObj(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);
  virtual ~CRedObj() {};

  void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

private:
  int bufferSize;
};
