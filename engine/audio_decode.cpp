#include "audio_decode.hpp"
#include "static_payload.hpp"

#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavutil/channel_layout.h>
#include <libavutil/error.h>
#include <libavutil/samplefmt.h>
#include <libswresample/swresample.h>
}

namespace {

void append_bytes(std::vector<uint8_t>& out, const void* data, size_t size) {
  const auto* bytes = static_cast<const uint8_t*>(data);
  out.insert(out.end(), bytes, bytes + size);
}

void append_u16(std::vector<uint8_t>& out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value & 0xff));
  out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
}

void append_u32(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value & 0xff));
  out.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>((value >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((value >> 24) & 0xff));
}

std::vector<uint8_t> pcm_to_wav(const std::vector<uint8_t>& pcm, int sample_rate, int channels) {
  std::vector<uint8_t> wav;
  const uint32_t data_size = static_cast<uint32_t>(pcm.size());
  const uint16_t ch = static_cast<uint16_t>(channels > 0 ? channels : 1);
  const uint32_t rate = static_cast<uint32_t>(sample_rate > 0 ? sample_rate : 8000);
  const uint16_t block = static_cast<uint16_t>(ch * 2);
  wav.reserve(44 + pcm.size());
  append_bytes(wav, "RIFF", 4);
  append_u32(wav, 36u + data_size);
  append_bytes(wav, "WAVE", 4);
  append_bytes(wav, "fmt ", 4);
  append_u32(wav, 16);
  append_u16(wav, 1);
  append_u16(wav, ch);
  append_u32(wav, rate);
  append_u32(wav, rate * block);
  append_u16(wav, block);
  append_u16(wav, 16);
  append_bytes(wav, "data", 4);
  append_u32(wav, data_size);
  append_bytes(wav, pcm.data(), pcm.size());
  return wav;
}

bool starts_with(const std::string& text, const char* prefix) {
  const size_t n = std::strlen(prefix);
  return text.size() >= n && text.compare(0, n, prefix) == 0;
}

bool unsupported_audio(const std::string& codec) {
  return starts_with(codec, "EVS") || starts_with(codec, "EVRC") || starts_with(codec, "telephone-event") ||
         starts_with(codec, "CN/") || starts_with(codec, "speex") || starts_with(codec, "SILK") ||
         starts_with(codec, "red/");
}

struct Spec {
  const char* decoder = nullptr;
  int sample_rate = 0;
  int channels = 0;
  int bits_per_coded_sample = 0;
  bool amr_payload = false;
};

bool spec_for(const std::string& codec, Spec& spec) {
  if (codec == "opus/48000") {
    spec = {"opus", 48000, decoded_pcm_channels(codec, 2), 0, false};
    return true;
  }
  if (codec == "G722/8000") {
    spec = {"g722", 16000, 1, 0, false};
    return true;
  }
  if (codec == "G729/8000") {
    spec = {"g729", 8000, 1, 0, false};
    return true;
  }
  if (codec == "G723/8000") {
    spec = {"g723_1", 8000, 1, 0, false};
    return true;
  }
  if (codec == "AMR/8000") {
    spec = {"amrnb", 8000, 1, 0, true};
    return true;
  }
  if (codec == "AMR-WB/16000") {
    spec = {"amrwb", 16000, 1, 0, true};
    return true;
  }
  if (codec == "GSM/8000" || codec == "GSM-FR/8000") {
    spec = {"gsm", 8000, 1, 0, false};
    return true;
  }
  if (codec == "iLBC/8000") {
    spec = {"ilbc", 8000, 1, 0, false};
    return true;
  }
  if (codec == "G726-16/8000" || codec == "AAL2-G726-16/8000") {
    spec = {"g726", 8000, 1, 2, false};
    return true;
  }
  if (codec == "G726-24/8000" || codec == "AAL2-G726-24/8000") {
    spec = {"g726", 8000, 1, 3, false};
    return true;
  }
  if (codec == "G726-32/8000" || codec == "AAL2-G726-32/8000") {
    spec = {"g726", 8000, 1, 4, false};
    return true;
  }
  if (codec == "G726-40/8000" || codec == "AAL2-G726-40/8000") {
    spec = {"g726", 8000, 1, 5, false};
    return true;
  }
  return false;
}

std::string av_error_text(int err) {
  char buf[128];
  av_strerror(err, buf, sizeof(buf));
  return buf;
}

class Decoder {
 public:
  ~Decoder() {
    swr_free(&swr_);
    av_frame_free(&frame_);
    avcodec_free_context(&ctx_);
  }

  bool open(const Spec& spec, std::string& error) {
    const AVCodec* codec = avcodec_find_decoder_by_name(spec.decoder);
    if (!codec) {
      error = std::string("decoder ") + spec.decoder + " is not in this build";
      return false;
    }
    ctx_ = avcodec_alloc_context3(codec);
    if (!ctx_) {
      error = "could not allocate a decoder";
      return false;
    }
    if (spec.sample_rate > 0) ctx_->sample_rate = spec.sample_rate;
    if (spec.channels > 0) {
      av_channel_layout_default(&ctx_->ch_layout, spec.channels);
      out_channels_ = spec.channels;
    }
    if (spec.bits_per_coded_sample > 0) ctx_->bits_per_coded_sample = spec.bits_per_coded_sample;
    const int opened = avcodec_open2(ctx_, codec, nullptr);
    if (opened < 0) {
      error = "could not open " + std::string(spec.decoder) + ": " + av_error_text(opened);
      return false;
    }
    frame_ = av_frame_alloc();
    amr_ = spec.amr_payload;
    return frame_ != nullptr;
  }

  bool push(const uint8_t* data, int size, std::string& error) {
    if (size <= 0) return true;
    if (decode_padded(data, size)) return true;
    if (amr_ && size > 1 && decode_padded(data + 1, size - 1)) return true;
    error = "could not decode a packet";
    return false;
  }

  bool flush(std::string& error) {
    if (avcodec_send_packet(ctx_, nullptr) < 0) return true;
    while (true) {
      const int got = avcodec_receive_frame(ctx_, frame_);
      if (got == AVERROR_EOF || got == AVERROR(EAGAIN)) return true;
      if (got < 0) {
        error = av_error_text(got);
        return false;
      }
      if (!take_frame(error)) return false;
    }
  }

  std::vector<uint8_t> pcm;
  int sample_rate = 0;
  int channels = 0;

 private:
  bool decode_padded(const uint8_t* data, int size) {
    std::vector<uint8_t> padded(static_cast<size_t>(size) + AV_INPUT_BUFFER_PADDING_SIZE, 0);
    std::memcpy(padded.data(), data, static_cast<size_t>(size));
    AVPacket packet;
    std::memset(&packet, 0, sizeof(packet));
    packet.data = padded.data();
    packet.size = size;
    if (avcodec_send_packet(ctx_, &packet) < 0) return false;
    bool any = false;
    while (true) {
      const int got = avcodec_receive_frame(ctx_, frame_);
      if (got == AVERROR(EAGAIN) || got == AVERROR_EOF) return any;
      if (got < 0) return false;
      std::string error;
      if (!take_frame(error)) return false;
      any = true;
    }
  }

  bool take_frame(std::string& error) {
    if (frame_->nb_samples <= 0) return true;
    if (!sample_rate) sample_rate = frame_->sample_rate;
    if (!channels) channels = frame_->ch_layout.nb_channels;
    if (!ensure_swr(error)) return false;
    const int out_count = swr_get_out_samples(swr_, frame_->nb_samples);
    if (out_count < 0) {
      error = "resample failed";
      return false;
    }
    std::vector<uint8_t> converted(static_cast<size_t>(out_count) * static_cast<size_t>(channels) * 2u);
    uint8_t* dest[1] = {converted.data()};
    const int samples = swr_convert(swr_, dest, out_count, (const uint8_t**)frame_->extended_data, frame_->nb_samples);
    if (samples < 0) {
      error = "resample failed";
      return false;
    }
    converted.resize(static_cast<size_t>(samples) * static_cast<size_t>(channels) * 2u);
    pcm.insert(pcm.end(), converted.begin(), converted.end());
    return true;
  }

  bool ensure_swr(std::string& error) {
    const int frame_channels = frame_->ch_layout.nb_channels > 0 ? frame_->ch_layout.nb_channels : 1;
    const int out_channels = out_channels_ > 0 ? out_channels_ : frame_channels;
    if (swr_ && swr_rate_ == frame_->sample_rate && swr_format_ == frame_->format &&
        swr_in_channels_ == frame_channels && swr_channels_ == out_channels) {
      return true;
    }
    swr_free(&swr_);
    AVChannelLayout out_layout;
    av_channel_layout_default(&out_layout, out_channels);
    const int created = swr_alloc_set_opts2(&swr_, &out_layout, AV_SAMPLE_FMT_S16, frame_->sample_rate, &frame_->ch_layout,
                                            static_cast<AVSampleFormat>(frame_->format), frame_->sample_rate, 0, nullptr);
    av_channel_layout_uninit(&out_layout);
    if (created < 0 || !swr_ || swr_init(swr_) < 0) {
      error = "could not set up resampling";
      return false;
    }
    swr_rate_ = frame_->sample_rate;
    swr_format_ = frame_->format;
    swr_in_channels_ = frame_channels;
    swr_channels_ = out_channels;
    channels = swr_channels_;
    sample_rate = swr_rate_;
    return true;
  }

  AVCodecContext* ctx_ = nullptr;
  AVFrame* frame_ = nullptr;
  SwrContext* swr_ = nullptr;
  int swr_rate_ = 0;
  int swr_format_ = -1;
  int swr_in_channels_ = 0;
  int swr_channels_ = 0;
  int out_channels_ = 0;
  bool amr_ = false;
};

}  // namespace

AudioWav decode_stream_wav(const std::string& codec, const std::string& media_kind, const std::string& filename_stem,
                           const std::vector<std::vector<uint8_t>>& payloads, const std::vector<uint8_t>& g711_pcm,
                           int g711_rate, int g711_channels) {
  AudioWav result;
  if (media_kind != "audio") return result;
  result.name = filename_stem + ".wav";
  if (codec == "PCMU/8000" || codec == "PCMA/8000") {
    if (g711_pcm.empty()) {
      result.status = "error";
      result.message = "no G.711 samples";
      return result;
    }
    result.bytes = pcm_to_wav(g711_pcm, g711_rate, g711_channels);
    result.sample_rate = g711_rate;
    result.channels = g711_channels;
    result.status = "ok";
    return result;
  }
  if (unsupported_audio(codec)) {
    result.status = "unsupported";
    result.message = "decoding not supported yet";
    return result;
  }
  Spec spec;
  if (!spec_for(codec, spec)) {
    result.status = "unsupported";
    result.message = "decoding not supported yet";
    return result;
  }
  Decoder decoder;
  if (!decoder.open(spec, result.message)) {
    result.status = "error";
    return result;
  }
  for (const std::vector<uint8_t>& payload : payloads) {
    if (payload.empty()) continue;
    if (!decoder.push(payload.data(), static_cast<int>(payload.size()), result.message)) {
      result.status = "error";
      if (result.message.empty()) result.message = "could not decode a packet";
      return result;
    }
  }
  if (!decoder.flush(result.message)) {
    result.status = "error";
    return result;
  }
  if (decoder.pcm.empty()) {
    result.status = "error";
    result.message = "decoder produced no samples";
    return result;
  }
  result.bytes = pcm_to_wav(decoder.pcm, decoder.sample_rate, decoder.channels);
  result.sample_rate = decoder.sample_rate;
  result.channels = decoder.channels;
  result.status = "ok";
  return result;
}
