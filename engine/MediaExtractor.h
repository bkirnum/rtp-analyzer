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

#ifdef __cplusplus
extern "C" {
#endif
#include <libavutil/opt.h>
#include <libavutil/channel_layout.h>
#include <libavutil/samplefmt.h>
#include <libavutil/common.h>
#include <libavutil/mathematics.h>
#include <libswresample/swresample.h>
#include <libavcodec/avcodec.h>
#ifdef __cplusplus
}
#endif

#include "Packet.h"
#include "rtptypes.h"


class media_extractor
{
public:
  media_extractor(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>&  options);
  virtual ~media_extractor();

  void Decrypt(AppStatus *status);

  virtual void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size);

  //protected: bool operator < (unsigned timestamp) const;

protected:
  bool getBits(const uint8_t *bytes, size_t length, int bit, int count, void* value);

  size_t   frame_size_;
#if 0
  std::string  payload_type_;
#endif

public:
  double         GetRTPSecPerSample() {
    return rtp_sec_per_sample_;
  };
protected:
  double         rtp_sec_per_sample_;
  double         frame_rate_;

//public: void Process(int *pTotalLostPackets, AppStatus *pStatus);

public:
  const std::string GetCoderLabel() {
    return coder_label_;
  };
  virtual const std::string GetCoderExtension() {
    return "";
  };
protected:
  std::string coder_label_;

  std::string   codec_;
  std::map<std::string, std::string>& options_;

public:
  std::string packet_bytes() {
    return packet_bytes_;
  };
protected:
  std::string packet_bytes_;

  std::string get_bits(unsigned value, size_t start, size_t length);
  std::string get_bytes(const uint8_t* payload, size_t start, size_t length);

  AVCodecContext* av_codec_context_ = nullptr;
  const AVCodec* av_codec_ = nullptr;
  AVCodecParserContext* av_codec_parser_context_ = nullptr;
  SwrContext* swr_context_ = nullptr;
  AVPacket* av_packet_ = nullptr;
  AVFrame* av_frame_ = nullptr;
  static const std::map<std::string, std::string> map_codec_names_sdp_to_libav_;
  uint8_t** sws_data_out_ = nullptr;
  int dst_nb_samples_ = 1024;
};


class media_extractor_audio : public media_extractor {
public:
  media_extractor_audio(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  virtual void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) = 0;
  size_t GetRTPSamplesPerFrame() {
    return frame_size_;
  };
  int GetSampleRate() {
    return sample_rate_;
  };

  const std::string GetCoderExtension() {
    return ".i16lin.pcm";
  };

  bool GetSilenceActive() {
    return silence_active_;
  };
protected:
  bool silence_active_;

public:
  size_t GetRTPSamplesLastPacket() {
    return rtp_samples_last_packet_;
  };
  void   SetRTPSamplesLastPacket(size_t a_uiRTPSamplesLastPacket) {
    rtp_samples_last_packet_ = a_uiRTPSamplesLastPacket;
  };
protected:
  size_t rtp_samples_last_packet_;

  int sample_rate_;
};


#define MAX_VIDEO_FRAME_SIZE 65536

class media_extractor_video: public media_extractor {
public:
  media_extractor_video(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options);

  virtual void get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) = 0;
  virtual uint16_t GetWidth() {return 0;};
  virtual uint16_t GetHeight() {return 0;};

  bool is_part_of_key_frame() {
    return packet_is_part_of_key_frame_;
  };
  unsigned GetNumVideoFramesInPacket() {
    return frames_in_packet_;
  };
  std::string& packet_info() {
    return packet_info_;
  };
  bool is_part_of_idr_frame() {
    return is_part_of_idr_frame_;
  };

  const std::string GetCoderExtension() {
    return "";
  };

protected:
  bool packet_is_part_of_key_frame_ = false;
  bool is_part_of_idr_frame_ = false;
  unsigned frames_in_packet_;
  std::string packet_info_;

  unsigned packet_number_ = 0;
  unsigned frame_number_ = 0;
};
