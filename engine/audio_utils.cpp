#include "audio_utils.h"

bool tone_generator::initialize(double frequency1, double frequency2, double level1, double level2, size_t sample_rate) {
  frequency1_ = frequency1;
  frequency2_ = frequency2;
  level1_ = level1;
  level2_ = level2;
  sample_rate_ = sample_rate;

  // TBD - Generate tones and populate tone vectors
  return true;
}

bool tone_generator::get(size_t samples, int16_t* buffer) {
  // TBD - Extract samples from tone vectors and fill buffer.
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
