#pragma once

#include <cstdint>
#include <vector>

bool mono_to_stereo_interleaved_16s(int16_t* p_inp, int16_t* p_out, size_t num);
bool interleaved_16s(int16_t* p_inp, int16_t* p_out, size_t num);

class tone_generator
{
public:
  tone_generator() {};
  virtual ~tone_generator() {};

  bool initialize(double frequency1, double frequency2, double level1, double level2, size_t sample_rate);
  bool get(size_t samples, int16_t* buffer);

private:
  double frequency1_;
  double frequency2_;
  double level1_;
  double level2_;
  size_t sample_rate_;

  double residual_ = 0;  // Hanldles case where msec requested does not evenly divide into samples per second.
  std::vector<int16_t> tone_vector1_;
  std::vector<int16_t> tone_vector2_;
};
