// Dual-tone synthesis, RFC 4733 field parsing, and DTMF frequency mapping.

#include "audio_utils.h"

#include <cmath>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

int fail(const std::string& message) {
  std::cerr << message << "\n";
  return 1;
}

double goertzel(const std::vector<int16_t>& samples, double freq, double rate) {
  const double w = 2.0 * 3.14159265358979323846 * freq / rate;
  const double coeff = 2.0 * std::cos(w);
  double s0 = 0;
  double s1 = 0;
  double s2 = 0;
  for (int16_t sample : samples) {
    s0 = sample + coeff * s1 - s2;
    s2 = s1;
    s1 = s0;
  }
  return s1 * s1 + s2 * s2 - coeff * s1 * s2;
}

double rms(const std::vector<int16_t>& samples) {
  double sum = 0;
  for (int16_t sample : samples) sum += static_cast<double>(sample) * sample;
  return std::sqrt(sum / samples.size());
}

}  // namespace

int main() {
  double low = 0;
  double high = 0;
  if (!dtmf_frequencies(5, low, high) || low != 770 || high != 1336) {
    return fail("digit 5 is not 770+1336 Hz");
  }
  if (!dtmf_frequencies(0, low, high) || low != 941 || high != 1336) {
    return fail("digit 0 is not 941+1336 Hz");
  }
  if (!dtmf_frequencies(11, low, high) || low != 941 || high != 1477) {
    return fail("# is not 941+1477 Hz");
  }
  if (!dtmf_frequencies(12, low, high) || low != 697 || high != 1633) {
    return fail("A is not 697+1633 Hz");
  }
  if (dtmf_frequencies(16, low, high)) return fail("event 16 is not a DTMF digit");

  const uint8_t payload[] = {5, 0x8a, 0x02, 0x80};
  telephone_event_fields fields;
  if (!parse_telephone_event(payload, 4, fields) || fields.event != 5 || !fields.end || fields.reserved ||
      fields.volume != 10 || fields.duration != 640) {
    return fail("telephone-event parse missed event, E bit, volume, or duration");
  }
  if (parse_telephone_event(payload, 3, fields)) return fail("short telephone-event payload was accepted");

  char label[48];
  telephone_event_label(5, label, sizeof(label));
  if (std::string(label) != "(5)  DTMF 5") return fail("DTMF label does not match the CSV text");
  telephone_event_label(36, label, sizeof(label));
  if (std::string(label) != "(36) Fax CNG            ") return fail("fax label does not match the native CSV text");

  tone_generator tone;
  if (!tone.initialize(770, 1336, 10, 10, 8000)) return fail("tone initialize failed");
  std::vector<int16_t> first(160);
  std::vector<int16_t> second(160);
  std::vector<int16_t> whole(320);
  if (!tone.get(160, first.data()) || !tone.get(160, second.data())) return fail("tone get failed");
  tone.initialize(770, 1336, 10, 10, 8000);
  if (!tone.get(320, whole.data())) return fail("tone get of 320 samples failed");
  for (size_t i = 0; i < 160; ++i) {
    if (first[i] != whole[i] || second[i] != whole[160 + i]) {
      return fail("tone phase is not continuous across calls");
    }
  }

  const double rate = 8000;
  const double peak_low = goertzel(whole, 770, rate);
  const double peak_high = goertzel(whole, 1336, rate);
  const double other = goertzel(whole, 697, rate);
  if (!(peak_low > other * 8 && peak_high > other * 8)) {
    return fail("digit 5 tone is missing the 770 Hz or 1336 Hz peak");
  }

  tone_generator loud;
  tone_generator quiet;
  loud.initialize(770, 1336, 0, 0, 8000);
  quiet.initialize(770, 1336, 20, 20, 8000);
  std::vector<int16_t> loud_samples(320);
  std::vector<int16_t> quiet_samples(320);
  loud.get(320, loud_samples.data());
  quiet.get(320, quiet_samples.data());
  if (!(rms(loud_samples) > rms(quiet_samples) * 4)) {
    return fail("volume 0 is not louder than volume 20");
  }
  for (int16_t sample : loud_samples) {
    if (sample == 32767 || sample == -32768) return fail("0 dBm0 tone clipped");
  }

  std::vector<int16_t> long_tone(60000);
  tone.initialize(770, 1336, 10, 10, 8000);
  if (!tone.get(long_tone.size(), long_tone.data())) return fail("long tone get failed");
  if (goertzel(long_tone, 770, rate) <= goertzel(long_tone, 697, rate) * 8) {
    return fail("long tone lost the DTMF peak");
  }

  std::cout << "tone generator ok\n";
  return 0;
}
