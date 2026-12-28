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

unsigned telephone_event_output_samples(unsigned duration_delta, unsigned event_clock, unsigned sample_rate) {
  if (duration_delta == 0 || event_clock == 0 || sample_rate == 0) return 0;
  return static_cast<unsigned>((static_cast<uint64_t>(duration_delta) * sample_rate + event_clock / 2) / event_clock);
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

const char* telephone_event_name(unsigned event) {
  switch (event) {
    case 0: return " DTMF 0";
    case 1: return " DTMF 1";
    case 2: return " DTMF 2";
    case 3: return " DTMF 3";
    case 4: return " DTMF 4";
    case 5: return " DTMF 5";
    case 6: return " DTMF 6";
    case 7: return " DTMF 7";
    case 8: return " DTMF 8";
    case 9: return " DTMF 9";
    case 10: return " DTMF *";
    case 11: return " DTMF #";
    case 12: return " DTMF A";
    case 13: return " DTMF B";
    case 14: return " DTMF C";
    case 15: return " DTMF D";
    case 32: return "Fax ANS            ";
    case 33: return "Fax /ANS           ";
    case 34: return "Fax ANSam          ";
    case 35: return "Fax /ANSam         ";
    case 36: return "Fax CNG            ";
    case 37: return "Fax V.21 ch 1 0 bit";
    case 38: return "Fax V.21 ch 1 1 bit";
    case 39: return "Fax V.21 ch 2 0 bit";
    case 40: return "Fax V.21 ch 2 1 bit";
    case 41: return "Fax CRdi           ";
    case 42: return "Fax CRdr           ";
    case 43: return "Fax CRe            ";
    case 44: return "Fax ESi            ";
    case 45: return "Fax ESr            ";
    case 46: return "Fax MRdi           ";
    case 47: return "Fax MRdr           ";
    case 48: return "Fax MRe            ";
    case 49: return "Fax CT             ";
    case 64: return "Off Hook             ";
    case 65: return "On Hook              ";
    case 66: return "Dial Tone            ";
    case 67: return "PABX int dial tone   ";
    case 68: return "Special dial tone    ";
    case 69: return "Second dial tone     ";
    case 70: return "Ringing tone         ";
    case 71: return "Special ring tone    ";
    case 72: return "Busy tone            ";
    case 73: return "Congestion tone      ";
    case 74: return "Special info tone    ";
    case 75: return "Comfort tone         ";
    case 76: return "Hold tone            ";
    case 77: return "Record tone          ";
    case 78: return "Caller waiting tone  ";
    case 79: return "Call waiting tone    ";
    case 80: return "Pay tone             ";
    case 81: return "Pos indication tone  ";
    case 82: return "Neg indication tone  ";
    case 83: return "Warning tone         ";
    case 84: return "Intrusion tone       ";
    case 85: return "Calling card svc tone";
    case 86: return "Payphone recog tone  ";
    case 87: return "CPE alerting signal  ";
    case 88: return "Off hook warning tone";
    case 89: return "Ring                 ";
    case 96: return "Acceptance tone             ";
    case 97: return "Confirmation tone           ";
    case 98: return "Dial tone, recall           ";
    case 99: return "End of 3 party service tone ";
    case 100: return "Facilities tone             ";
    case 101: return "Line lockout tone           ";
    case 102: return "Number unobtainable tone    ";
    case 103: return "Offering tone               ";
    case 104: return "Permanent signal tone       ";
    case 105: return "Preemption tone             ";
    case 106: return "Queue tone                  ";
    case 107: return "Refusal tone                ";
    case 108: return "Route tone                  ";
    case 109: return "Valid tone                  ";
    case 110: return "Waiting tone                ";
    case 111: return "Warning tone (end of period)";
    case 112: return "Warning tone (PIP tone)     ";
    case 128: return "MF 0                        ";
    case 129: return "MF 1                        ";
    case 130: return "MF 2                        ";
    case 131: return "MF 3                        ";
    case 132: return "MF 4                        ";
    case 133: return "MF 5                        ";
    case 134: return "MF 6                        ";
    case 135: return "MF 7                        ";
    case 136: return "MF 8                        ";
    case 137: return "MF 9                        ";
    case 138: return "MF K0 or KP (start of pulsg)";
    case 139: return "MF K1                       ";
    case 140: return "MF K2                       ";
    case 141: return "MF S0 to ST (end of pulsing)";
    case 142: return "MF S1                       ";
    case 143: return "MF S3                       ";
    case 144: return "ABCD signalling 144         ";
    case 145: return "ABCD signalling 145         ";
    case 146: return "ABCD signalling 146         ";
    case 147: return "ABCD signalling 147         ";
    case 148: return "ABCD signalling 148         ";
    case 149: return "ABCD signalling 149         ";
    case 150: return "ABCD signalling 150         ";
    case 151: return "ABCD signalling 151         ";
    case 152: return "ABCD signalling 152         ";
    case 153: return "ABCD signalling 153         ";
    case 154: return "ABCD signalling 154         ";
    case 155: return "ABCD signalling 155         ";
    case 156: return "ABCD signalling 156         ";
    case 157: return "ABCD signalling 157         ";
    case 158: return "ABCD signalling 158         ";
    case 159: return "ABCD signalling 159         ";
    case 160: return "Wink                        ";
    case 161: return "Wink off                    ";
    case 162: return "Incoming seizure            ";
    case 163: return "Seizure                     ";
    case 164: return "Unseize circuit             ";
    case 165: return "Continuity test             ";
    case 166: return "Default continuity tone     ";
    case 167: return "Continuity tone (single)    ";
    case 168: return "Continuity test send        ";
    case 169: return "169 ?                       ";
    case 170: return "Continuity verified         ";
    case 171: return "Loopback                    ";
    case 172: return "Old milliwatt tone (1000 Hz)";
    case 173: return "New milliwatt tone (1004 Hz)";
    default: return nullptr;
  }
}

void telephone_event_label(unsigned event, char* out, size_t out_size) {
  if (!out || out_size == 0) return;
  const char* name = telephone_event_name(event);
  if (name) {
    std::snprintf(out, out_size, "(%u) %s", event, name);
    return;
  }
  std::snprintf(out, out_size, "Unknown Event %u", event);
}

telephone_event_step telephone_event_tracker::update(uint32_t rtp_timestamp,
                                                     const telephone_event_fields& event) {
  telephone_event_step step;
  // A retransmitted first packet still has the marker bit. Restart only when
  // inactive, or on a new RTP timestamp or event code.
  step.new_event = !active_ || rtp_timestamp != timestamp_ || event.event != event_;
  if (step.new_event) {
    active_ = true;
    timestamp_ = rtp_timestamp;
    event_ = event.event;
    duration_prev_ = 0;
  }
  if (event.duration > duration_prev_) {
    step.duration_delta = event.duration - duration_prev_;
    duration_prev_ = event.duration;
  }
  return step;
}

void telephone_event_tracker::reset() {
  active_ = false;
  timestamp_ = 0;
  event_ = 0;
  duration_prev_ = 0;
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
