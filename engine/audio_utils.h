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
// Duration is in the telephone-event clock. Output samples follow the playback rate.
unsigned telephone_event_output_samples(unsigned duration_delta, unsigned event_clock, unsigned sample_rate);
bool dtmf_frequencies(unsigned event, double& low_hz, double& high_hz);
const char* dtmf_digit_name(unsigned event);
// Same text rtp_process writes in the RFC2833 Event column, without CSV quotes.
void telephone_event_label(unsigned event, char* out, size_t out_size);

struct telephone_event_step {
  bool new_event = false;
  unsigned duration_delta = 0;
};

// RFC 4733 telephone-event state machine shared by native and browser paths:
// starts a new event on inactive/timestamp/event-code change (not on a
// retransmitted marker-only first packet), advances the duration watermark
// monotonically without rewinding on shorter durations, and emits zero samples
// for repeated end packets.
class telephone_event_tracker {
 public:
  telephone_event_step update(uint32_t rtp_timestamp, const telephone_event_fields& event);
  void reset();
  bool active() const { return active_; }
  uint32_t timestamp() const { return timestamp_; }
  uint8_t event() const { return event_; }
  unsigned duration_watermark() const { return duration_prev_; }

 private:
  bool active_ = false;
  uint32_t timestamp_ = 0;
  uint8_t event_ = 0;
  unsigned duration_prev_ = 0;
};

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
