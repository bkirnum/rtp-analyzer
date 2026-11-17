#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include "detect.hpp"

namespace {

void usage() {
  std::cerr << "usage: rtp_detect <file.pcap> [--json] [--memory]\n";
  std::cerr << "  --memory  read the file with the built-in pcap reader instead of libpcap\n";
}

}  // namespace

int main(int argc, char** argv) {
  bool json = false;
  bool memory = false;
  std::string filename;
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--json") json = true;
    else if (arg == "--memory") memory = true;
    else if (arg == "--help" || arg == "-h") {
      usage();
      return 0;
    } else if (!arg.empty() && arg[0] == '-') {
      usage();
      return 2;
    } else if (filename.empty()) filename = arg;
    else {
      usage();
      return 2;
    }
  }
  if (filename.empty()) {
    usage();
    return 2;
  }

  DetectResult result;
  if (memory) {
    std::ifstream input(filename, std::ios::binary);
    if (!input) {
      std::cerr << "cannot read " << filename << "\n";
      return 1;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    result = detect_rtp_streams_buffer(bytes.data(), bytes.size());
  } else {
    result = detect_rtp_streams(filename);
  }
  if (!result.error.empty()) {
    std::cerr << result.error << "\n";
    return 1;
  }
  if (json) std::cout << candidates_to_json(result);
  else std::cout << candidates_to_table(result);
  return 0;
}
