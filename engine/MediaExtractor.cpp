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
#include "static_payload.hpp"

#if LIBAVCODEC_VERSION_MAJOR < 59 // FFMPEG < 5.0
#define FFMPEG_4
#else
#define FFMPEG_5
#endif

const std::map<std::string, std::string> media_extractor::map_codec_names_sdp_to_libav_ = {
     { "PCMA/8000", "pcm_alaw" }
   , { "PCMU/8000", "pcm_mulaw" }
   , { "G723/8000", "g723_1" }
   , { "G722/8000", "g722" }
   , { "G729/8000", "g729" }
   , { "G7221/16000", "g722" }
   , { "G7221/32000", "g722" }
   , { "opus/48000", "opus" }
   , { "EVRC", "evrc" }
   , { "EVRCNW/16000", "evrc" }
   , { "EVRCNW0/16000", "evrc" }
   , { "EVRCNW1/16000", "evrc" }
   , { "EVRCWB/16000", "evrc" }
   , { "EVRCWB0/16000", "evrc" }
   , { "EVRCWB1/16000", "evrc" }
   , { "EVRCB/8000", "evrc" }
   , { "EVRCB0/8000", "evrc" }
   , { "EVRCB1/8000", "evrc" }
   , { "GSM/8000", "gsm" }
   , { "AMR/8000", "amrnb" }
   , { "AMR-WB/16000", "amrwb" }
   , { "G726-16/8000", "g726" }
   , { "G726-24/8000", "g726" }
   , { "G726-32/8000", "g726" }
   , { "G726-40/8000", "g726" }
   , { "iLBC/8000", "ilbc" }
};

std::string zero_filled_hex(unsigned value, unsigned width) {
  std::stringstream ss;
   ss << "0x" << std::hex << std::setw(width) << std::setfill('0') << value;
   return ss.str();
}

media_extractor::media_extractor(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : coder_label_("unknown")
   , frame_size_(0)
   , codec_(codec)
   , options_(options) {
  //m_pRTPPayload = realtime_transport_protocol_->payload();
  //m_uRTPPayloadSize = realtime_transport_protocol_->payload_size();
  std::string av_codec_name;
  if (!map_codec_names_sdp_to_libav_.count(codec_))
    return;
  av_codec_name = map_codec_names_sdp_to_libav_.at(codec_);
  if (nullptr == (av_codec_ = avcodec_find_decoder_by_name(av_codec_name.c_str()))) {
    fprintf(stderr, "nullptr == avcodec_find_decoder_by_name(%s)\n", av_codec_name.c_str());
    return;
  }
  if (nullptr == (av_codec_parser_context_ = av_parser_init(av_codec_->id))) {
    fprintf(stderr, "nullptr == av_parser_init(%08x) %s\n", av_codec_->id, av_codec_name.c_str());
    return;
  }
  if (nullptr == (av_codec_context_ = avcodec_alloc_context3(av_codec_))) {
    fprintf(stderr, "nullptr == avcodec_alloc_context3(%p) %s\n", av_codec_, av_codec_name.c_str());
    return;
  }
  if (codec_.find("opus") != std::string::npos) {
    const int pcm_channels = decoded_pcm_channels(codec_, 2);
#if defined(FFMPEG_5)
    av_channel_layout_default(&av_codec_context_->ch_layout, pcm_channels);
#else
    av_codec_context_->channels = pcm_channels;
    av_codec_context_->channel_layout = AV_CH_LAYOUT_MONO;
#endif
  }
  if (int ret = avcodec_open2(av_codec_context_, av_codec_, NULL) < 0) {
    fprintf(stderr, "%d == avcodec_open2(%p, %p, NULL) %s\n", ret, av_codec_context_, av_codec_, av_codec_name.c_str());
    return;
  }
#if 1
  if (av_codec_context_->sample_fmt != AV_SAMPLE_FMT_S16) {
    if (nullptr == (swr_context_ = swr_alloc())) return;
#if defined(FFMPEG_5)
    av_opt_set_chlayout(swr_context_, "in_chlayout", &av_codec_context_->ch_layout, 0);
#else //4.4
    av_opt_set_int(swr_context_, "in_channel_layout", av_get_default_channel_layout(av_codec_context_->channels), 0);
#endif
    av_opt_set_int(swr_context_, "in_sample_rate", av_codec_context_->sample_rate, 0);
    av_opt_set_sample_fmt(swr_context_, "in_sample_fmt", av_codec_context_->sample_fmt, 0);

#if defined(FFMPEG_5)
    av_opt_set_chlayout(swr_context_, "out_chlayout", &av_codec_context_->ch_layout, 0);
#else //4.4
    av_opt_set_int(swr_context_, "out_channel_layout", av_get_default_channel_layout(av_codec_context_->channels), 0);
#endif
    av_opt_set_int(swr_context_, "out_sample_rate", av_codec_context_->sample_rate, 0);
    av_opt_set_sample_fmt(swr_context_, "out_sample_fmt", AV_SAMPLE_FMT_S16, 0);
    if (int ret = swr_init(swr_context_) < 0) {
      fprintf(stderr, "%d == swr_init(%p) %s\n", ret, swr_context_, av_codec_name.c_str());
      return;
    }
#if defined(FFMPEG_5)
    //int src_linesize;
    //if (int ret = av_samples_alloc_array_and_samples(&sws_data_out_, &src_linesize, av_codec_context_->ch_layout.nb_channels, dst_nb_samples_, AV_SAMPLE_FMT_S16, 0) < 0)
    //{
    //  fprintf(stderr, "%d == av_samples_alloc_array_and_samples(%p, %p, %d, %d, AV_SAMPLE_FMT_S16, 0) %s\n", ret, &sws_data_inp_, &src_linesize, av_codec_context_->ch_layout.nb_channels, src_nb_samples_, av_codec_name.c_str());
    //  return;
    //}
    int dst_linesize;
    if (int ret = av_samples_alloc_array_and_samples(&sws_data_out_, &dst_linesize, av_codec_context_->ch_layout.nb_channels, dst_nb_samples_, AV_SAMPLE_FMT_S16, 0) < 0) {
      fprintf(stderr, "%d == av_samples_alloc_array_and_samples(%p, %p, %d, %d, AV_SAMPLE_FMT_S16, 0) %s\n", ret, &sws_data_out_, &dst_linesize, av_codec_context_->ch_layout.nb_channels, dst_nb_samples_, av_codec_name.c_str());
      return;
    }
#else //4.4
    int dst_linesize;
    if (int ret = av_samples_alloc_array_and_samples(&sws_data_out_, &dst_linesize, av_codec_context_->channels, dst_nb_samples_, AV_SAMPLE_FMT_S16, 0) < 0) {
      fprintf(stderr, "%d == av_samples_alloc_array_and_samples(%p, %p, %d, %d, AV_SAMPLE_FMT_S16, 0) %s\n", ret, &sws_data_out_, &dst_linesize, av_codec_context_->channels, dst_nb_samples_, av_codec_name.c_str());
      return;
    }
#endif
  }
#endif
  if (nullptr == (av_packet_ = av_packet_alloc())) return;
  if (nullptr == (av_frame_ = av_frame_alloc())) return;
}

media_extractor::~media_extractor() {
   av_frame_free(&av_frame_);
   av_packet_free(&av_packet_);
   swr_free(&swr_context_);
   // avcodec_free_context() closes the codec. avcodec_close() is gone in FFmpeg 8.
   avcodec_free_context(&av_codec_context_);
   if ((nullptr != sws_data_out_) && (nullptr != &sws_data_out_[0])) av_freep(&sws_data_out_[0]);
}

void media_extractor::get_media(const uint8_t* payload, size_t payload_size, uint8_t* data, size_t& data_size) {
  size_t decoded_size = 0;

  data_size = 0;
  if (!av_codec_parser_context_ || !av_codec_context_) {
    //fprintf(stderr, "av_codec_parser_context_ %p av_codec_context_ %p\n", av_codec_parser_context_, av_codec_context_);
    return;
  }
  if (int ret = av_parser_parse2(av_codec_parser_context_, av_codec_context_, &av_packet_->data, &av_packet_->size,
    payload, static_cast<int>(payload_size), AV_NOPTS_VALUE, AV_NOPTS_VALUE, 0) < 0) {
    fprintf(stderr, "%d == av_parser_parse2(%p, %p, %p, %p, %p, %zu, AV_NOPTS_VALUE, AV_NOPTS_VALUE, 0)\n", ret, av_codec_parser_context_, av_codec_context_, &av_packet_->data, &av_packet_->size, payload, payload_size);
    return;
  }
  if (int ret = avcodec_send_packet(av_codec_context_, av_packet_) < 0) {
    fprintf(stderr, "%d == avcodec_send_packet(%p, %p)\n", ret, av_codec_parser_context_, av_codec_context_);
  }
  while (int ret = avcodec_receive_frame(av_codec_context_, av_frame_) >= 0) {
    if (nullptr != swr_context_) {
      if (av_frame_->nb_samples > dst_nb_samples_) {
        av_freep(&sws_data_out_[0]);
#if defined(FFMPEG_5)
        //int src_linesize;
        //if (int ret = av_samples_alloc(sws_data_inp_, &src_linesize, av_codec_context_->ch_layout.nb_channels, av_frame_->nb_samples, AV_SAMPLE_FMT_S16, 0) < 0)
        //{
        //  fprintf(stderr, "%d == av_samples_alloc(%p, %p, %d, %d, AV_SAMPLE_FMT_S16, 0)\n", ret, sws_data_inp_, &src_linesize, av_codec_context_->ch_layout.nb_channels, av_frame_->nb_samples);
        //}
        int dst_linesize;
        if (int ret = av_samples_alloc(sws_data_out_, &dst_linesize, av_codec_context_->ch_layout.nb_channels, av_frame_->nb_samples, AV_SAMPLE_FMT_S16, 0) < 0) {
          fprintf(stderr, "%d == av_samples_alloc(%p, %p, %d, %d, AV_SAMPLE_FMT_S16, 0)\n", ret, sws_data_out_, &dst_linesize, av_codec_context_->ch_layout.nb_channels, av_frame_->nb_samples);
        }
#else
        int dst_linesize;
        if (int ret = av_samples_alloc(sws_data_out_, &dst_linesize, av_codec_context_->channels, av_frame_->nb_samples, AV_SAMPLE_FMT_S16, 0) < 0) {
          fprintf(stderr, "%d == av_samples_alloc(%p, %p, %d, %d, AV_SAMPLE_FMT_S16, 0)\n", ret, sws_data_out_, &dst_linesize, av_codec_context_->channels, av_frame_->nb_samples);
        }
#endif
        dst_nb_samples_ = av_frame_->nb_samples;
      }
      if (int ret = swr_convert(swr_context_, sws_data_out_, av_frame_->nb_samples, (const uint8_t**)av_frame_->data, av_frame_->nb_samples) < 0) {
        fprintf(stderr, "%d == swr_convert(%p, %p, %d, %p, %d)\n", ret, swr_context_, sws_data_out_, av_frame_->nb_samples, av_frame_->data, av_frame_->nb_samples);
      }
      //decoded_size = av_get_bytes_per_sample(AV_SAMPLE_FMT_S16) * av_frame_->nb_samples;
      //memcpy(data + data_size, sws_data_out_[0], decoded_size);
      int sample_size = av_get_bytes_per_sample(AV_SAMPLE_FMT_S16);
      decoded_size = sample_size * av_frame_->nb_samples * av_codec_context_->ch_layout.nb_channels;
      //for (int i = 0; i < av_frame_->nb_samples; i++)
      //  for (int ch = 0; ch < av_codec_context_->ch_layout.nb_channels; ch++)
      //    memcpy(data + sample_size * i * ch, sws_data_out_[ch] + sample_size * i, sample_size);
      memcpy(data, sws_data_out_[0], decoded_size);
    } else {
      int sample_size = av_get_bytes_per_sample(av_codec_context_->sample_fmt);
      decoded_size = sample_size * av_frame_->nb_samples * av_codec_context_->ch_layout.nb_channels;
      // Interleave the channel samples
      int offset = 0;
      for (int i = 0; i < av_frame_->nb_samples; i++) {
        for (int ch = 0; ch < av_codec_context_->ch_layout.nb_channels; ch++) {
          memcpy(data + offset, av_frame_->data[ch] + sample_size * i, sample_size);
          offset += sample_size;
        }
      }
    }
    data_size += decoded_size;
  }
}

void media_extractor::Decrypt(AppStatus *pStatus) {
   *pStatus = STATUS_NO_ERROR;
   return;
}

bool media_extractor::getBits(const uint8_t *bytes, size_t length, int bit, int count, void* value) {
  if (value == nullptr)
    return false;
  unsigned word = 0;
  if (bytes == nullptr || bit < 0 || count <= 0 || count > 32) {
    *(unsigned*)value = word;
    return false;
  }
  const size_t last = static_cast<size_t>(bit) + static_cast<size_t>(count) - 1;
  if ((last >> 3) >= length) {
    *(unsigned*)value = word;
    return false;
  }

  size_t byte;
  size_t offset;

  for (int i = bit; i < (bit + count); i++) {
    word <<= 1;
    byte = (i >> 3);
    offset = 7 - (i & 0x7);
    word |= ((bytes[byte] & (1 << offset)) ? 1 : 0);
  }
  *(unsigned*)value = word;
  return true;
}

//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

#define MAX_SILENCE_PADDING_SAMPLES 100000
#define MAX_PAYLOAD_SAMPLES         100000

media_extractor_audio::media_extractor_audio(std::shared_ptr<packet> packet , std::string& codec, std::map<std::string, std::string>& options) : media_extractor(packet, codec, options)
   , silence_active_(false)
   , rtp_samples_last_packet_(0) {
  frame_rate_ = 10.0;
  frame_size_ = 80;
  rtp_sec_per_sample_ = (10.0/80.0/1000.0);

  coder_label_ = codec.substr(0, codec.find_first_of("/"));
  if (std::string::npos != codec.find("AMR")) {
    if ((!options_.count("octet-align")) || (options_["octet-align"] == "0")) {
       coder_label_ += "-be";
    } else {
       coder_label_ += "-oa";
    }
  } else if (std::string::npos != codec.find("opus")) {
    int rtp_clock_rate = 48000;
    int sample_rate = rtp_clock_rate;
    int channels = decoded_pcm_channels(codec, 2);

    if (options_.count("maxplaybackrate")) sample_rate = stoi(options_["maxplaybackrate"]);
    if (options_.count("sprop-maxcapturerate")) sample_rate = stoi(options_["sprop-maxcapturerate"]);

//      if (sample_rate.empty()) sample_rate = "16000";
//      coder_label_ += "-" + sample_rate + "-" + to_string(channels);
    frame_size_ = (unsigned)(rtp_clock_rate * channels * 0.02);
    rtp_sec_per_sample_ = (1.0 / rtp_clock_rate);
  } else if ((std::string::npos != codec.find("red")) || (std::string::npos != codec.find("speex"))) {
    int rtp_clock_rate = 0;
    int sample_rate = 0;
    int channels = 1;

    if (options_.count("sample_rate")) sample_rate = stoi(options_["sample_rate"]);
    rtp_clock_rate = sample_rate;
    frame_size_ = (unsigned)(rtp_clock_rate * channels * 0.02);
    rtp_sec_per_sample_ = (1.0 / rtp_clock_rate);
  }
}


media_extractor_video::media_extractor_video(std::shared_ptr<packet> packet, std::string& codec, std::map<std::string, std::string>& options) : media_extractor(packet, codec, options) {
  rtp_sec_per_sample_ = (1.0/90000.0);

  coder_label_ = codec.substr(0, codec.find_first_of("/"));
}

#if 0
unsigned media_extractor_video::WriteMedia() {
  rtp_sec_per_sample_  = (1.0 / 90000.0);
  //rtp_time_curr_          = ((double ) m_uiRTPTimeStampCurr * rtp_sec_per_sample_);
#if 0
  if ((payload_type_ == H261_T) || (payload_type_ == H263_T) || (payload_type_ == global_options_.m_ucPayloadType_H263Video) || (payload_type_ == global_options_.m_ucPayloadType_MPEG4Video) || (payload_type_ == global_options_.m_ucPayloadType_H264Video) || (payload_type_ == global_options_.m_ucPayloadType_VP8)) {
    if (decodedSize < 100000) { // Is this correct for all video coders?
       m_ofsFileMedia.write(videoBuffer, decodedSize);
    } else {
       // Warning / Error payload too large.
    }
  }
#endif
  return decodedSize;
}
#endif

std::string media_extractor::get_bits(unsigned value, size_t start, size_t length) {
  std::stringstream ss;
  size_t length_remaining = length;
  if ((start >= 0) && (start <= 7) && (length > 0) && (length <= 8)) {
    for (auto i = 0; i < start; i++) {
      ss << ". ";
      if (i == 3) ss << " ";
    }
    for (auto i = start; i < start + length; i++) {
      ss << ((value >> --length_remaining) & 0x01) << " ";
      if (i == 3) ss << " ";
    }
    for (auto i = start + length; i < 8; i++) {
      ss << ". ";
      if (i == 3) ss << " ";
    }
  }
  return ss.str();
}

std::string media_extractor::get_bytes(const uint8_t* payload, size_t start, size_t length) {
  std::stringstream ss;
  if (length) ss << "  ";
  for (auto i = 0; i < length; ) {
    ss << zero_filled_hex(static_cast<unsigned>(payload[start + i]), 2);
    i++;
    if ((i % 19) && (i < length)) ss << ", ";
    if (!(i % 19) && (i < length)) ss << ",\n  ";
    //if (!(i % 19) || (i < length)) ss << " ";
  }
  return ss.str();
}
