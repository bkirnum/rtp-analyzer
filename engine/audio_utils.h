#pragma once

#include <cstdint>
#include <vector>

bool mono_to_stereo_interleaved_16s(int16_t* p_inp, int16_t* p_out, size_t num);
bool interleaved_16s(int16_t* p_inp, int16_t* p_out, size_t num);

// RFC 4733 telephone-event payload. Volume is the 6-bit field (0 to -63 dBm0).
struct telephone_event_fields {
  uint8_t event = 0;
  bool end = false;
  bool reserved = false;
  uint8_t volume = 0;
  uint16_t duration = 0;
};

bool parse_telephone_event(const uint8_t* payload, int size, telephone_event_fields& out);
bool dtmf_frequencies(unsigned event, double& low_hz, double& high_hz);
const char* dtmf_digit_name(unsigned event);
// Same text rtp_process writes in the RFC2833 Event column, without CSV quotes.
void telephone_event_label(unsigned event, char* out, size_t out_size);

class tone_generator
{
public:
  tone_generator() {};
  virtual ~tone_generator() {};

  bool initialize(double frequency1, double frequency2, double level1, double level2, size_t sample_rate);
  bool get(size_t samples, int16_t* buffer);

private:
  double frequency1_ = 0;
  double frequency2_ = 0;
  double level1_ = 0;
  double level2_ = 0;
  size_t sample_rate_ = 0;
  double amplitude1_ = 0;
  double amplitude2_ = 0;
  double phase1_ = 0;
  double phase2_ = 0;

  double residual_ = 0;  // Hanldles case where msec requested does not evenly divide into samples per second.
  std::vector<int16_t> tone_vector1_;
  std::vector<int16_t> tone_vector2_;
};
