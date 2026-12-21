// Unit tests for video RTP payload extractors (AV1, VP8, VP9, H.264, MPEG-4,
// H.263, H.261): null/empty payload guards, null output-buffer handling, stale
// data_size reset, and VP8 keyframe start-code dimension parsing.

#include "MediaExtractors.h"
#include "bitstream.h"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

int fail(const std::string& message) {
  std::cerr << "FAIL: " << message << "\n";
  return 1;
}

template <typename Extractor>
int check_null_and_empty_guards(const std::string& name, std::string codec,
                                const std::vector<uint8_t>& valid_payload) {
  std::map<std::string, std::string> options;
  Extractor extractor(std::shared_ptr<packet>{}, codec, options);
  std::vector<uint8_t> out(256, 0xCC);
  const uint8_t dummy = 0x00;

  // 1. Null payload with zero length must clear stale data_size.
  size_t data_size = 777;
  extractor.get_media(nullptr, 0, out.data(), data_size);
  if (data_size != 0) {
    return fail(name + ": get_media(nullptr, 0, buf) left stale data_size=" + std::to_string(data_size));
  }

  // 2. Non-null payload with zero length must clear stale data_size.
  data_size = 777;
  extractor.get_media(&dummy, 0, out.data(), data_size);
  if (data_size != 0) {
    return fail(name + ": get_media(ptr, 0, buf) left stale data_size=" + std::to_string(data_size));
  }

  // 3. Null payload with null output buffer and zero length must clear stale data_size.
  data_size = 777;
  extractor.get_media(nullptr, 0, nullptr, data_size);
  if (data_size != 0) {
    return fail(name + ": get_media(nullptr, 0, nullptr) left stale data_size=" + std::to_string(data_size));
  }

  // 4. Null payload with non-zero length must not dereference nullptr and must clear data_size.
  data_size = 777;
  extractor.get_media(nullptr, 8, out.data(), data_size);
  if (data_size != 0) {
    return fail(name + ": get_media(nullptr, 8, buf) left stale data_size=" + std::to_string(data_size));
  }

  data_size = 777;
  extractor.get_media(nullptr, 8, nullptr, data_size);
  if (data_size != 0) {
    return fail(name + ": get_media(nullptr, 8, nullptr) left stale data_size=" + std::to_string(data_size));
  }

  // 5. Valid payload with null output buffer (CSV metadata pass) must not crash and must report 0 bytes copied.
  data_size = 777;
  extractor.get_media(valid_payload.data(), valid_payload.size(), nullptr, data_size);
  if (data_size != 0) {
    return fail(name + ": get_media(valid, len, nullptr) left stale data_size=" + std::to_string(data_size));
  }

  // 6. Valid payload followed by empty payload reusing the same data_size must reset data_size to 0.
  data_size = 0;
  extractor.get_media(valid_payload.data(), valid_payload.size(), out.data(), data_size);
  extractor.get_media(nullptr, 0, out.data(), data_size);
  if (data_size != 0) {
    return fail(name + ": empty packet after valid packet left stale data_size=" + std::to_string(data_size));
  }
  if (extractor.is_part_of_key_frame()) {
    return fail(name + ": empty packet after valid packet left keyframe flag set");
  }

  return 0;
}

int check_av1() {
  // Aggregation header (W=1, N=1 -> 0x18) + minimal OBU bytes.
  const std::vector<uint8_t> valid = {0x18, 0x08, 0x00, 0x00, 0x00, 0x00};
  if (int status = check_null_and_empty_guards<av1obj>("AV1", "AV1/90000", valid)) {
    return status;
  }

  std::string codec = "AV1/90000";
  std::map<std::string, std::string> options;
  av1obj extractor(std::shared_ptr<packet>{}, codec, options);
  std::vector<uint8_t> out(64, 0);
  size_t data_size = 0;
  extractor.get_media(valid.data(), valid.size(), out.data(), data_size);
  if (data_size != valid.size() || std::memcmp(out.data(), valid.data(), valid.size()) != 0) {
    return fail("AV1: valid payload copy mismatch");
  }
  return 0;
}

int check_vp8() {
  // Extended VP8 descriptor (X=1, S=1, PID=0, I=1, 15-bit PictureID=1): 4 bytes
  // + 3-byte VP8 payload header (P=0 keyframe)
  // + 3-byte start code 0x9d 0x01 0x2a
  // + little-endian 640 (0x0280) x 360 (0x0168)
  const std::vector<uint8_t> keyframe = {
      0x90, 0x80, 0x80, 0x01,
      0x30, 0x00, 0x00,
      0x9D, 0x01, 0x2A,
      0x80, 0x02, 0x68, 0x01,
      0xAA, 0xBB,
  };
  if (int status = check_null_and_empty_guards<CVP8Obj>("VP8", "VP8/90000", keyframe)) {
    return status;
  }

  std::string codec = "VP8/90000";
  std::map<std::string, std::string> options;
  std::vector<uint8_t> out(64, 0);
  size_t data_size = 0;

  // Valid keyframe: descriptor (4 bytes) stripped, dimensions parsed.
  {
    CVP8Obj extractor(std::shared_ptr<packet>{}, codec, options);
    extractor.get_media(keyframe.data(), keyframe.size(), out.data(), data_size);
    if (!extractor.is_part_of_key_frame()) {
      return fail("VP8: valid keyframe did not set is_part_of_key_frame()");
    }
    if (extractor.GetWidth() != 640 || extractor.GetHeight() != 360) {
      return fail("VP8: expected 640x360, got " + std::to_string(extractor.GetWidth()) + "x" +
                  std::to_string(extractor.GetHeight()));
    }
    if (data_size != keyframe.size() - 4) {
      return fail("VP8: expected copied size " + std::to_string(keyframe.size() - 4) + ", got " +
                  std::to_string(data_size));
    }
  }

  // Keyframe flag P=0 but bad start code: dimensions must not be parsed.
  {
    std::vector<uint8_t> bad_start = keyframe;
    bad_start[7] = 0x00;
    CVP8Obj extractor(std::shared_ptr<packet>{}, codec, options);
    extractor.get_media(bad_start.data(), bad_start.size(), out.data(), data_size);
    if (extractor.GetWidth() != 0 || extractor.GetHeight() != 0) {
      return fail("VP8: invalid start code should not set width/height");
    }
  }

  // Keyframe with valid start code but truncated before width/height: must return safely.
  {
    const std::vector<uint8_t> truncated(keyframe.begin(), keyframe.begin() + 12);
    CVP8Obj extractor(std::shared_ptr<packet>{}, codec, options);
    data_size = 99;
    extractor.get_media(truncated.data(), truncated.size(), out.data(), data_size);
    if (data_size != 0 || extractor.GetWidth() != 0 || extractor.GetHeight() != 0) {
      return fail("VP8: truncated keyframe header was not guarded");
    }
  }

  // Descriptor-only 1-byte payload (S=0, X=0): 0 media bytes, no crash.
  {
    const std::vector<uint8_t> desc_only = {0x00};
    CVP8Obj extractor(std::shared_ptr<packet>{}, codec, options);
    data_size = 99;
    extractor.get_media(desc_only.data(), desc_only.size(), out.data(), data_size);
    if (data_size != 0) {
      return fail("VP8: descriptor-only packet produced non-zero data_size");
    }
  }

  return 0;
}

int check_vp9() {
  // Continuation packet (I=0, P=1, L=0, F=0, B=0, E=1, V=0, Z=0 -> 0x44) + 4 payload bytes.
  const std::vector<uint8_t> continuation = {0x44, 0x11, 0x22, 0x33, 0x44};
  if (int status = check_null_and_empty_guards<CVP9Obj>("VP9", "VP9/90000", continuation)) {
    return status;
  }

  std::string codec = "VP9/90000";
  std::map<std::string, std::string> options;
  std::vector<uint8_t> out(64, 0);
  size_t data_size = 0;

  // Continuation packet strips the 1-byte descriptor.
  {
    CVP9Obj extractor(std::shared_ptr<packet>{}, codec, options);
    extractor.get_media(continuation.data(), continuation.size(), out.data(), data_size);
    if (data_size != 4 || std::memcmp(out.data(), continuation.data() + 1, 4) != 0) {
      return fail("VP9: continuation payload copy mismatch");
    }
  }

  // Descriptor-only 1-byte payload: 0 media bytes, no crash.
  {
    const std::vector<uint8_t> desc_only = {0x44};
    CVP9Obj extractor(std::shared_ptr<packet>{}, codec, options);
    data_size = 99;
    extractor.get_media(desc_only.data(), desc_only.size(), out.data(), data_size);
    if (data_size != 0) {
      return fail("VP9: descriptor-only packet produced non-zero data_size");
    }
  }

  return 0;
}

int check_other_video_extractors_and_bitstream() {
  // bitstream must not dereference a null pointer even with non-zero size.
  {
    bitstream bs(nullptr, 16);
    unsigned value = 0xDEAD;
    if (bs.get_bits(1, value)) {
      return fail("bitstream: get_bits succeeded on nullptr buffer");
    }
  }

  const std::vector<uint8_t> h264_nal = {0x65, 0x88, 0x84, 0x21};
  if (int status = check_null_and_empty_guards<CH264VideoObj>("H264", "H264/90000", h264_nal)) {
    return status;
  }

  const std::vector<uint8_t> mpeg4_vop = {0x00, 0x00, 0x01, 0xB6, 0x00, 0x11};
  if (int status = check_null_and_empty_guards<CMPEG4VideoObj>("MPEG4", "MP4V-ES/90000", mpeg4_vop)) {
    return status;
  }

  const std::vector<uint8_t> h263_pkt = {0x00, 0x00, 0x11, 0x22, 0x33, 0x44};
  if (int status = check_null_and_empty_guards<CH263Obj>("H263", "H263/90000", h263_pkt)) {
    return status;
  }

  const std::vector<uint8_t> h261_pkt = {0x00, 0x01, 0x02, 0x03};
  if (int status = check_null_and_empty_guards<CH261Obj>("H261", "H261/90000", h261_pkt)) {
    return status;
  }

  return 0;
}

}  // namespace

int main() {
  if (int status = check_av1()) return status;
  if (int status = check_vp8()) return status;
  if (int status = check_vp9()) return status;
  if (int status = check_other_video_extractors_and_bitstream()) return status;
  std::cout << "video extractor tests ok\n";
  return 0;
}
