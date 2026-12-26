#include "audio_utils.h"

#include <cmath>
#include <cstdio>

namespace {

constexpr double kPi = 3.14159265358979323846;

// Peak amplitude of one DTMF tone at 0 dBm0. Two tones sum below full scale.
constexpr double kTonePeak = 10000.0;

double tone_amplitude(double level_dbm0) {
  if (level_dbm0 < 0) level_dbm0 = 0;
  if (level_dbm0 > 63) level_dbm0 = 63;
  return kTonePeak * std::pow(10.0, -level_dbm0 / 20.0);
}

void wrap_phase(double& phase) {
  const double two_pi = 2.0 * kPi;
  if (phase >= two_pi || phase < 0) {
    phase = std::fmod(phase, two_pi);
    if (phase < 0) phase += two_pi;
  }
}

}  // namespace

bool parse_telephone_event(const uint8_t* payload, int size, telephone_event_fields& out) {
  out = telephone_event_fields{};
  if (!payload || size < 4) return false;
  out.event = payload[0];
  out.end = (payload[1] & 0x80) != 0;
  out.reserved = (payload[1] & 0x40) != 0;
  out.volume = static_cast<uint8_t>(payload[1] & 0x3f);
  out.duration = static_cast<uint16_t>((payload[2] << 8) | payload[3]);
  return true;
}

bool dtmf_frequencies(unsigned event, double& low_hz, double& high_hz) {
  static const double kLow[4] = {697, 770, 852, 941};
  static const double kHigh[4] = {1209, 1336, 1477, 1633};
  // Event order is 0-9, *, #, A-D. Digit 0 sits on the 941/1336 key.
  static const int kRow[16] = {3, 0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 0, 1, 2, 3};
  static const int kCol[16] = {1, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 2, 3, 3, 3, 3};
  if (event > 15) return false;
  low_hz = kLow[kRow[event]];
  high_hz = kHigh[kCol[event]];
  return true;
}

const char* dtmf_digit_name(unsigned event) {
  static const char* kNames[16] = {
      "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "*", "#", "A", "B", "C", "D"};
  if (event > 15) return "";
  return kNames[event];
}

void telephone_event_label(unsigned event, char* out, size_t out_size) {
  if (!out || out_size == 0) return;
  const char* digit = dtmf_digit_name(event);
  if (digit[0] != '\0') {
    std::snprintf(out, out_size, "(%u)  DTMF %s", event, digit);
    return;
  }
  std::snprintf(out, out_size, "Unknown Event %u", event);
}

bool tone_generator::initialize(double frequency1, double frequency2, double level1, double level2, size_t sample_rate) {
  frequency1_ = frequency1;
  frequency2_ = frequency2;
  level1_ = level1;
  level2_ = level2;
  sample_rate_ = sample_rate;
  amplitude1_ = tone_amplitude(level1);
  amplitude2_ = tone_amplitude(level2);
  phase1_ = 0;
  phase2_ = 0;
  return sample_rate_ > 0 && frequency1_ > 0 && frequency2_ > 0;
}

bool tone_generator::get(size_t samples, int16_t* buffer) {
  if (!buffer || sample_rate_ == 0) return false;
  const double step1 = 2.0 * kPi * frequency1_ / static_cast<double>(sample_rate_);
  const double step2 = 2.0 * kPi * frequency2_ / static_cast<double>(sample_rate_);
  for (size_t i = 0; i < samples; ++i) {
    double sample = amplitude1_ * std::sin(phase1_) + amplitude2_ * std::sin(phase2_);
    if (sample > 32767.0) sample = 32767.0;
    if (sample < -32768.0) sample = -32768.0;
    buffer[i] = static_cast<int16_t>(std::lrint(sample));
    phase1_ += step1;
    phase2_ += step2;
    wrap_phase(phase1_);
    wrap_phase(phase2_);
  }
  return true;
}

bool mono_to_stereo_interleaved_16s(int16_t* p_inp, int16_t* p_out, size_t num) {
  if (!p_inp) return false;
  if (!p_out) return false;

  //Same input used for left and right channels
  for (auto i = 0; i < num; i++) {
    p_out[i * 2] = p_inp[i];
    p_out[i * 2 + 1] = p_inp[i];
  }
  return true;
}
